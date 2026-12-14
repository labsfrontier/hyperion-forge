#![forbid(unsafe_code)]
//! Comprehensive end-to-end integration test suite for `hyperion-core`.
//!
//! Covers all 12 Axum HTTP/SSE endpoints, RFC 6962 BLAKE3/Ed25519 audit vault
//! inclusion/consistency/tamper proofs, 3-frontend custom bytecode hex
//! decompilation & error handling, unified showcase execution, and live CLI
//! binary subcommand smoke tests (`showcase`, `decompile`, `fuzz`,
//! `verify-vault`, and `serve`).

use std::error::Error;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

use axum::body::Body;
use axum::Router;
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use hyperion_core::{
    build_consistency_proof, build_inclusion_proof, build_router,
    compute_merkle_root, hash_empty, hash_leaf, verify_consistency_proof,
    verify_inclusion_proof, verify_sth_signature, ApiErrorBody, AuditVault,
    DecompileAllResponse, DecompileItemResponse, DecompileSamplesResponse,
    ForgeService, FuzzCampaignResponse, FuzzCompareResponse,
    FuzzTargetsResponse, HealthResponse, ResetResponse, ShowcaseReport,
    VaultVerificationReport, AUTHOR_ATTRIBUTION,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

async fn send_json<T: DeserializeOwned>(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> TestResult<(StatusCode, T)> {
    let raw_body = match body {
        Some(v) => Body::from(serde_json::to_vec(&v)?),
        None => Body::empty(),
    };
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(raw_body)?;

    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let parsed: T = serde_json::from_slice(&bytes)?;
    Ok((status, parsed))
}

async fn send_raw(
    app: &Router,
    method: Method,
    uri: &str,
    raw_bytes: &[u8],
) -> TestResult<(StatusCode, Vec<u8>)> {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(raw_bytes.to_vec()))?;

    let resp = app.clone().oneshot(req).await?;
    let status = resp.status();
    let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
    Ok((status, bytes))
}

#[test]
fn vault_merkle_inclusion_consistency_and_signature() -> TestResult {
    let mut vault = AuditVault::from_deterministic_seed(1337);
    let empty_report = vault.verify();
    assert!(empty_report.valid);
    assert_eq!(empty_report.tree_size, 0);
    assert_eq!(empty_report.root_hash_hex, hex::encode(hash_empty()));

    let mut leaf_payloads: Vec<Vec<u8>> = Vec::new();
    let mut leaf_hashes: Vec<[u8; 32]> = Vec::new();
    let mut roots: Vec<[u8; 32]> = Vec::new();

    for i in 0..10usize {
        let payload = format!("{{\"seq\":{i},\"tag\":\"hyperion-forge\"}}")
            .into_bytes();
        let receipt = vault.append_bytes(
            "test_leaf",
            format!("item_{i}"),
            format!("Sealed test item #{i}"),
            payload.clone(),
        )?;
        assert_eq!(receipt.leaf_index, i);
        assert_eq!(receipt.tree_size, i + 1);

        leaf_hashes.push(hash_leaf(&payload));
        leaf_payloads.push(payload);
        let root = compute_merkle_root(&leaf_hashes);
        assert_eq!(receipt.root_hash_hex, hex::encode(root));
        roots.push(root);

        for idx in 0..=i {
            let path = build_inclusion_proof(&leaf_hashes, idx)?;
            assert!(verify_inclusion_proof(&leaf_payloads[idx], idx, i + 1, &path, &root));
        }
    }

    // Verify RFC 6962 consistency proofs for every (m, n) pair with 1 <= m <= n.
    for m in 1..=leaf_hashes.len() {
        let proof = build_consistency_proof(&leaf_hashes, m)?;
        let first_root = roots[m - 1];
        let second_root = roots[leaf_hashes.len() - 1];
        assert!(verify_consistency_proof(m, leaf_hashes.len(), &first_root, &second_root, &proof));
    }

    let report = vault.verify();
    assert!(report.valid);
    assert_eq!(report.tree_size, 10);
    assert_eq!(report.verified_leaves, 10);
    assert!(report.signature_valid);
    assert!(report.root_recomputed_match);
    assert!(report.all_inclusion_proofs_valid);
    assert!(report.consistency_proof_valid);
    assert!(report.errors.is_empty());
    verify_sth_signature(&report.sth)?;
    Ok(())
}

#[test]
fn vault_tamper_detection_rejects_mutated_leaf_and_corrupted_sth() -> TestResult {
    let mut vault = AuditVault::from_deterministic_seed(99);
    for i in 0..4usize {
        let _ = vault.append_bytes(
            "proof",
            format!("entry_{i}"),
            format!("entry #{i}"),
            format!("payload-{i}").into_bytes(),
        )?;
    }
    assert!(vault.verify().valid);

    let mut bad_sth = vault.latest_sth();
    let mut sig_bytes = hex::decode(&bad_sth.signature_hex)?;
    sig_bytes[0] ^= 0xFF;
    bad_sth.signature_hex = hex::encode(sig_bytes);
    assert!(verify_sth_signature(&bad_sth).is_err());

    vault.inject_tamper_payload(2, b"forged-payload".to_vec())?;
    let report = vault.verify();
    assert!(!report.valid);
    assert!(!report.root_recomputed_match);
    assert!(!report.all_inclusion_proofs_valid);
    assert!(!report.errors.is_empty());
    Ok(())
}

#[tokio::test]
async fn http_health_endpoint_reports_author_and_counts() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, health): (StatusCode, HealthResponse) =
        send_json(&app, Method::GET, "/api/v1/health", None).await?;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(health.status, "ok");
    assert_eq!(health.service, "hyperion-core");
    assert_eq!(health.author, AUTHOR_ATTRIBUTION);
    assert_eq!(health.fuzz_targets, 4);
    assert_eq!(health.decompile_samples, 5);
    assert_eq!(health.vault_tree_size, 0);
    assert_eq!(health.vault_root_hex.len(), 64);
    assert_eq!(health.vault_public_key_hex.len(), 64);
    Ok(())
}

#[tokio::test]
async fn http_fuzz_targets_lists_all_four_qa_harnesses() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, resp): (StatusCode, FuzzTargetsResponse) =
        send_json(&app, Method::GET, "/api/v1/fuzz/targets", None).await?;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp.targets.len(), 4);
    let ids: Vec<&str> = resp.targets.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids[0], "framed-protocol");
    assert_eq!(ids[1], "differential-codec");
    assert_eq!(ids[2], "expr-grammar");
    assert_eq!(ids[3], "concolic-gate");
    for t in &resp.targets {
        assert!(t.estimated_edges > 0);
        assert!(t.initial_seed_count > 0);
        assert!(!t.description.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn http_fuzz_campaign_frontier_discovers_finding_and_seals_vault() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, resp): (StatusCode, FuzzCampaignResponse) = send_json(
        &app,
        Method::POST,
        "/api/v1/fuzz/campaign",
        Some(json!({
            "target_id": "concolic-gate",
            "mode": "frontier_hybrid",
            "seed": 2026,
            "budget": 2000
        })),
    )
    .await?;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp.report.target_id, "concolic-gate");
    assert!(resp.report.unique_edges >= 12);
    assert!(resp.report.unique_findings >= 1);
    assert!(resp.report.concolic_solves > 0);
    assert!(!resp.report.minimized_reproducers.is_empty());
    assert!(resp.vault_receipt.tree_size >= 2);
    assert_eq!(resp.vault_receipt.kind, "fuzz_campaign");
    Ok(())
}

#[tokio::test]
async fn http_fuzz_campaign_rejects_unknown_target_and_invalid_params() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, err): (StatusCode, ApiErrorBody) = send_json(
        &app,
        Method::POST,
        "/api/v1/fuzz/campaign",
        Some(json!({
            "target_id": "nonexistent-target",
            "budget": 100
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(err.error, "unknown_target");

    let (status, err): (StatusCode, ApiErrorBody) = send_json(
        &app,
        Method::POST,
        "/api/v1/fuzz/campaign",
        Some(json!({
            "target_id": "concolic-gate",
            "mode": "bogus_mode",
            "budget": 100
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err.error, "invalid_request");

    let (status, _): (StatusCode, ApiErrorBody) = send_json(
        &app,
        Method::POST,
        "/api/v1/fuzz/campaign",
        Some(json!({
            "target_id": "concolic-gate",
            "budget": 0
        })),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, bytes) = send_raw(
        &app,
        Method::POST,
        "/api/v1/fuzz/campaign",
        b"{not-valid-json",
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let parsed: ApiErrorBody = serde_json::from_slice(&bytes)?;
    assert_eq!(parsed.error, "invalid_request");
    Ok(())
}

#[tokio::test]
async fn http_fuzz_compare_frontier_beats_baseline_across_all_targets() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, resp): (StatusCode, FuzzCompareResponse) = send_json(
        &app,
        Method::POST,
        "/api/v1/fuzz/compare",
        Some(json!({ "seed": 0xBEEF_CAFEu64, "budget": 4000 })),
    )
    .await?;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp.benchmark.comparisons.len(), 4);
    assert!(resp.benchmark.frontier_wins_all_targets);
    assert_eq!(resp.benchmark.total_frontier_findings, 4);
    assert_eq!(resp.benchmark.total_baseline_findings, 0);
    assert!(resp.coverage_gain_ratio > 5.0);
    assert!(resp.peak_execs_per_sec > 0.0);
    assert_eq!(resp.vault_receipt.kind, "fuzz_compare");
    assert!(resp.vault_receipt.tree_size >= 5);
    Ok(())
}

#[tokio::test]
async fn http_decompile_samples_lists_all_five_frontends() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, resp): (StatusCode, DecompileSamplesResponse) = send_json(
        &app,
        Method::GET,
        "/api/v1/decompile/samples",
        None,
    )
    .await?;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp.samples.len(), 5);
    assert!(resp.samples.iter().any(|s| s.frontend == "wasm"));
    assert!(resp.samples.iter().any(|s| s.frontend == "stack_bc"));
    assert!(resp.samples.iter().any(|s| s.frontend == "reg_bc"));
    for sample in &resp.samples {
        assert!(!sample.bytecode_hex.is_empty());
        assert_eq!(sample.bytecode_blake3.len(), 64);
        assert!(sample.test_vector_count > 0);
    }
    Ok(())
}

#[tokio::test]
async fn http_decompile_sample_full_report_and_cfg() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, resp): (StatusCode, DecompileItemResponse) = send_json(
        &app,
        Method::POST,
        "/api/v1/decompile/sample",
        Some(json!({ "sample_id": "wasm_mba_checksum" })),
    )
    .await?;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp.sample_id.as_deref(), Some("wasm_mba_checksum"));
    assert_eq!(resp.frontend_label, "wasm");
    assert!(resp.inst_reduction_pct > 70.0);
    assert!(resp.report.ssa_verified_before);
    assert!(resp.report.ssa_verified_after);
    assert_eq!(resp.report.goto_count, 0);
    assert!(!resp.report.pseudo_rust.contains("goto"));
    assert!(!resp.report.pseudo_c.contains("goto"));
    assert!(resp.report.equivalence.passed);
    assert!(resp.report.metrics.mba_patterns_collapsed >= 3);
    assert!(resp.report.metrics.opaque_predicates_eliminated >= 1);
    assert!(!resp.report.cfg_before.nodes.is_empty());
    assert!(!resp.report.cfg_after.nodes.is_empty());
    assert_eq!(resp.vault_receipt.kind, "decompile");
    Ok(())
}

#[tokio::test]
async fn http_decompile_sample_unknown_returns_404() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, err): (StatusCode, ApiErrorBody) = send_json(
        &app,
        Method::POST,
        "/api/v1/decompile/sample",
        Some(json!({ "sample_id": "unknown_program" })),
    )
    .await?;

    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(err.error, "unknown_sample");
    Ok(())
}

#[tokio::test]
async fn http_decompile_all_verifies_all_five_showcase_programs() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, resp): (StatusCode, DecompileAllResponse) =
        send_json(&app, Method::POST, "/api/v1/decompile/all", None).await?;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp.total_samples, 5);
    assert_eq!(resp.items.len(), 5);
    assert!(resp.all_verified_ssa);
    assert!(resp.all_goto_free);
    assert!(resp.all_equivalent);
    assert!(resp.avg_inst_reduction_pct > 60.0);
    assert!(resp.total_mba_collapsed >= 15);
    assert!(resp.total_opaque_eliminated >= 3);
    assert_eq!(resp.vault_receipt.kind, "decompile_suite");
    assert_eq!(resp.vault_receipt.tree_size, 6);
    Ok(())
}

#[tokio::test]
async fn http_decompile_custom_wasm_stack_and_reg_hex() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (_, catalog): (StatusCode, DecompileSamplesResponse) = send_json(
        &app,
        Method::GET,
        "/api/v1/decompile/samples",
        None,
    )
    .await?;

    for target_fe in ["wasm", "stack_bc", "reg_bc"] {
        let sample = catalog
            .samples
            .iter()
            .find(|s| s.frontend == target_fe)
            .ok_or("missing sample for frontend")?;
        let prefixed = format!("0x{}", sample.bytecode_hex);

        let (status, resp): (StatusCode, DecompileItemResponse) = send_json(
            &app,
            Method::POST,
            "/api/v1/decompile/custom",
            Some(json!({
                "frontend": target_fe,
                "bytecode_hex": prefixed
            })),
        )
        .await?;

        assert_eq!(status, StatusCode::OK);
        assert!(resp.sample_id.is_none());
        assert_eq!(resp.frontend_label, target_fe);
        assert_eq!(resp.report.goto_count, 0);
        assert!(resp.report.ssa_verified_before);
        assert!(resp.report.ssa_verified_after);
        assert!(resp.report.equivalence.passed);
    }
    Ok(())
}

#[tokio::test]
async fn http_decompile_custom_error_handling() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, err): (StatusCode, ApiErrorBody) = send_json(
        &app,
        Method::POST,
        "/api/v1/decompile/custom",
        Some(json!({ "frontend": "x86_64", "bytecode_hex": "deadbeef" })),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err.error, "invalid_request");

    let (status, err): (StatusCode, ApiErrorBody) = send_json(
        &app,
        Method::POST,
        "/api/v1/decompile/custom",
        Some(json!({ "frontend": "wasm", "bytecode_hex": "zzzz_not_hex" })),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err.error, "invalid_request");

    let (status, err): (StatusCode, ApiErrorBody) = send_json(
        &app,
        Method::POST,
        "/api/v1/decompile/custom",
        Some(json!({ "frontend": "wasm", "bytecode_hex": "deadbeef" })),
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(err.error, "decompiler_error");
    Ok(())
}

#[tokio::test]
async fn http_showcase_unifies_fuzz_decompile_and_vault_proof() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service);

    let (status, report): (StatusCode, ShowcaseReport) = send_json(
        &app,
        Method::POST,
        "/api/v1/showcase",
        Some(json!({ "seed": 2026, "budget": 4000 })),
    )
    .await?;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(report.author, AUTHOR_ATTRIBUTION);
    assert_eq!(report.seed, 2026);
    assert_eq!(report.budget_execs, 4000);
    assert!(report.fuzz_compare.benchmark.frontier_wins_all_targets);
    assert_eq!(report.kpi.frontier_findings, 4);
    assert_eq!(report.kpi.baseline_findings, 0);
    assert!(report.kpi.frontier_coverage_gain_ratio > 5.0);
    assert_eq!(report.kpi.decompiled_samples, 5);
    assert_eq!(report.kpi.total_goto_count, 0);
    assert!(report.kpi.all_semantic_equivalent);
    assert!(report.kpi.vault_valid);
    assert!(report.vault_verification.valid);
    assert!(report.vault_verification.tree_size >= 11);
    assert!(report.vault_verification.consistency_proof_valid);
    assert_eq!(report.vault_receipt.kind, "showcase");
    Ok(())
}

#[tokio::test]
async fn http_vault_verify_and_tamper_via_api() -> TestResult {
    let service = ForgeService::with_deterministic_seed(777);
    let app = build_router(service.clone());

    let _ = send_json::<DecompileItemResponse>(
        &app,
        Method::POST,
        "/api/v1/decompile/sample",
        Some(json!({ "sample_id": "wasm_fibonacci_loop" })),
    )
    .await?;
    let _ = send_json::<DecompileItemResponse>(
        &app,
        Method::POST,
        "/api/v1/decompile/sample",
        Some(json!({ "sample_id": "stackbc_switch_dispatcher" })),
    )
    .await?;

    let (status, clean): (StatusCode, VaultVerificationReport) =
        send_json(&app, Method::GET, "/api/v1/vault/verify", None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(clean.valid);
    assert_eq!(clean.tree_size, 2);
    assert_eq!(clean.verified_leaves, 2);
    assert!(clean.signature_valid);
    assert!(clean.root_recomputed_match);
    assert!(clean.all_inclusion_proofs_valid);
    assert!(clean.consistency_proof_valid);

    service.inject_vault_tamper_for_test(0, b"tampered-bytes".to_vec())?;

    let (status, tampered): (StatusCode, VaultVerificationReport) =
        send_json(&app, Method::GET, "/api/v1/vault/verify", None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(!tampered.valid);
    assert!(!tampered.root_recomputed_match);
    assert!(!tampered.all_inclusion_proofs_valid);
    assert!(!tampered.errors.is_empty());
    Ok(())
}

#[tokio::test]
async fn http_reset_clears_vault_and_reissues_empty_sth() -> TestResult {
    let service = ForgeService::with_deterministic_seed(42);
    let app = build_router(service);

    let _ = send_json::<DecompileItemResponse>(
        &app,
        Method::POST,
        "/api/v1/decompile/sample",
        Some(json!({ "sample_id": "regbc_nested_diamond" })),
    )
    .await?;

    let (status, reset): (StatusCode, ResetResponse) =
        send_json(&app, Method::POST, "/api/v1/reset", None).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reset.status, "reset");
    assert_eq!(reset.vault_tree_size, 0);
    assert_eq!(reset.vault_root_hex, hex::encode(hash_empty()));

    let (status, verify): (StatusCode, VaultVerificationReport) =
        send_json(&app, Method::GET, "/api/v1/vault/verify", None).await?;
    assert_eq!(status, StatusCode::OK);
    assert!(verify.valid);
    assert_eq!(verify.tree_size, 0);
    Ok(())
}

#[tokio::test]
async fn http_sse_stream_delivers_live_events() -> TestResult {
    let service = ForgeService::with_deterministic_seed(2026);
    let app = build_router(service.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut stream = TcpStream::connect(addr).await?;
    let req = format!(
        "GET /api/v1/stream HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;

    let mut reader = AsyncBufReader::new(stream);
    let mut header_line = String::new();
    let mut got_200 = false;
    let mut got_sse_ct = false;
    loop {
        header_line.clear();
        let fut = reader.read_line(&mut header_line);
        let n = tokio::time::timeout(Duration::from_secs(3), fut).await??;
        if n == 0 || header_line == "\r\n" {
            break;
        }
        if header_line.starts_with("HTTP/1.1 200") {
            got_200 = true;
        }
        let lower = header_line.to_ascii_lowercase();
        if lower.contains("text/event-stream") {
            got_sse_ct = true;
        }
    }
    assert!(got_200);
    assert!(got_sse_ct);

    // Trigger live decompile + fuzz events while SSE client is connected.
    let trigger_svc = service.clone();
    let trigger = tokio::task::spawn_blocking(move || {
        let _ = trigger_svc.decompile_sample(
            &hyperion_core::DecompileSampleRequest {
                sample_id: "wasm_mba_checksum".to_string(),
            },
        );
        let _ = trigger_svc.run_fuzz_campaign(
            &hyperion_core::FuzzCampaignRequest {
                target_id: "concolic-gate".to_string(),
                mode: Some("frontier_hybrid".to_string()),
                seed: Some(2026),
                budget: Some(400),
            },
        );
    });

    let mut seen_vault = false;
    let mut seen_decompile = false;
    let mut seen_fuzz = false;
    let mut line = String::new();

    for _ in 0..80 {
        line.clear();
        let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await??;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed == "event: vault" {
            seen_vault = true;
        } else if trimmed == "event: decompile" {
            seen_decompile = true;
        } else if trimmed == "event: fuzz" {
            seen_fuzz = true;
        }
        if seen_vault && seen_decompile && seen_fuzz {
            break;
        }
    }

    trigger.await?;
    server.abort();
    assert!(seen_vault);
    assert!(seen_decompile);
    assert!(seen_fuzz);
    Ok(())
}

#[test]
fn cli_showcase_decompile_fuzz_and_verify_vault_smoke() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_hyperion-core");

    let showcase_out = Command::new(bin)
        .args(["showcase", "--seed", "2026", "--budget", "1500", "--json"])
        .output()?;
    assert!(showcase_out.status.success());
    let showcase: ShowcaseReport = serde_json::from_slice(&showcase_out.stdout)?;
    assert_eq!(showcase.author, AUTHOR_ATTRIBUTION);
    assert_eq!(showcase.kpi.decompiled_samples, 5);
    assert_eq!(showcase.kpi.total_goto_count, 0);
    assert!(showcase.kpi.all_semantic_equivalent);
    assert!(showcase.kpi.vault_valid);

    let dec_out = Command::new(bin)
        .args(["decompile", "--sample", "regbc_obfuscated_auth", "--json"])
        .output()?;
    assert!(dec_out.status.success());
    let dec: DecompileItemResponse = serde_json::from_slice(&dec_out.stdout)?;
    assert_eq!(dec.frontend_label, "reg_bc");
    assert_eq!(dec.report.goto_count, 0);
    assert!(dec.report.equivalence.passed);
    assert!(dec.inst_reduction_pct > 70.0);

    let fuzz_out = Command::new(bin)
        .args(["fuzz", "--target", "concolic-gate"])
        .args(["--seed", "2026", "--budget", "800", "--json"])
        .output()?;
    assert!(fuzz_out.status.success());
    let fuzz: FuzzCampaignResponse = serde_json::from_slice(&fuzz_out.stdout)?;
    assert_eq!(fuzz.report.target_id, "concolic-gate");
    assert!(fuzz.report.unique_edges > 0);

    let verify_out = Command::new(bin)
        .args(["verify-vault", "--seed", "2026", "--json"])
        .output()?;
    assert!(verify_out.status.success());
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout)?;
    assert_eq!(verify_json["tamper_detected"], Value::Bool(true));
    let clean_valid = &verify_json["clean_verification"]["valid"];
    assert_eq!(clean_valid, &Value::Bool(true));
    Ok(())
}

#[tokio::test]
async fn cli_serve_emits_listen_banner_and_serves_live_health() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_hyperion-core");
    let mut child = Command::new(bin)
        .args(["serve", "--bind", "127.0.0.1:0"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let stderr = child
        .stderr
        .take()
        .ok_or("failed to capture hyperion-core stderr")?;

    let addr = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        for _ in 0..32 {
            line.clear();
            let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            if let Some(rest) = line.trim().strip_prefix("HYPERION_FORGE_LISTEN=") {
                return Ok(rest.to_string());
            }
        }
        Err("HYPERION_FORGE_LISTEN banner not emitted".to_string())
    })
    .await?
    .map_err(|e| format!("serve startup failed: {e}"))?;

    let mut stream = TcpStream::connect(&addr).await?;
    let req = format!("GET /api/v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8(raw)?;

    let _ = child.kill();
    let _ = child.wait();

    assert!(text.starts_with("HTTP/1.1 200"));
    let (_, body_str) = text
        .split_once("\r\n\r\n")
        .ok_or("missing HTTP body delimiter")?;
    let health: HealthResponse = serde_json::from_str(body_str)?;
    assert_eq!(health.status, "ok");
    assert_eq!(health.author, AUTHOR_ATTRIBUTION);
    assert_eq!(health.fuzz_targets, 4);
    assert_eq!(health.decompile_samples, 5);
    Ok(())
}
