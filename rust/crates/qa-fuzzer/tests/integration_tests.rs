//! End-to-end integration tests for `qa-fuzzer`.

use qa_fuzzer::{
    bucket_index, build_target, classify_hit_count, compute_rare_edge_energy, crossover_expr,
    ddmin, ddmin_with_budget, eval_guard, generate_expr, generate_i2s_candidates, list_target_ids,
    mutate_expr, mutate_tlv_packet_valid_crc, parse_expr, repair_frame_crc32, run_campaign,
    run_campaign_on_target, run_comparative_benchmark, solve_guard, solve_negated_guard,
    synthesize_branch_flips, verify_one_minimal, BanditScheduler, ByteOrder, CmpBytesEvent,
    CmpU32Event, ComparativeBenchmarkReport, CoverageMap, CoverageSnapshot, ExecutionTrace,
    FindingSignature, FramedPacket, FuzzConfig, FuzzError, FuzzMode, I2sMatchKind, MutationOp,
    QaTarget, SolveMethod, SymExpr, SymGuard, SymPred, TargetOutcome, TlvRecord, FRAME_MAGIC,
    MAP_SIZE,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

fn ser_err(e: serde_json::Error) -> FuzzError {
    FuzzError::Serialization(e.to_string())
}

#[test]
fn coverage_bitmap_size_quantization_and_snapshot_serialization() -> Result<(), FuzzError> {
    let mut trace = ExecutionTrace::new();
    assert_eq!(trace.trace_bitmap().len(), MAP_SIZE);
    assert_eq!(MAP_SIZE, 65_536);

    let mut map = CoverageMap::new();
    assert_eq!(map.virgin_bits().len(), MAP_SIZE);

    // Exercise exact bucket transitions: 1, 2, 3, 4, 8, 16, 32, 128.
    let thresholds = [1u8, 2, 3, 4, 8, 16, 32, 128];
    for (expected_idx, &count) in thresholds.iter().enumerate() {
        assert_eq!(bucket_index(count), Some(expected_idx as u8));
        assert_eq!(classify_hit_count(count), 1u8 << expected_idx);

        trace.reset();
        for _ in 0..count {
            trace.record_branch(0x0042);
        }
        let delta = map.merge_trace(&trace);
        assert!(delta.interesting);
    }

    let snap = map.snapshot(10, 5);
    assert_eq!(snap.map_size, MAP_SIZE);
    assert!(snap.unique_edges >= 1);
    assert!(!snap.rarest_edges.is_empty());
    assert_eq!(snap.bitmap_blake3.len(), 64);

    let json = serde_json::to_string(&snap).map_err(ser_err)?;
    let roundtrip: CoverageSnapshot = serde_json::from_str(&json).map_err(ser_err)?;
    assert_eq!(roundtrip.bitmap_blake3, snap.bitmap_blake3);
    assert_eq!(roundtrip.unique_edges, snap.unique_edges);
    Ok(())
}

#[test]
fn redqueen_i2s_solves_four_byte_magic_and_arith_delta_in_one_step() {
    let seed = b"NOPE\x00\x00\x00\x01";
    let got_magic = u32::from_be_bytes([seed[0], seed[1], seed[2], seed[3]]);
    let cmp_magic = CmpU32Event {
        loc: 1,
        lhs: got_magic,
        rhs: 0x4859_5052, // "HYPR"
    };
    let cands = generate_i2s_candidates(seed, &[cmp_magic], &[], 16);
    assert!(cands.iter().any(|c| c.kind == I2sMatchKind::ExactU32Be
        && c.offset == 0
        && &c.input[0..4] == b"HYPR"));

    // Arithmetic-offset I2S: target compared (word + 5) == 0x1234_5678.
    let arith_seed = 0x0000_0100u32.to_be_bytes();
    let cmp_arith = CmpU32Event {
        loc: 2,
        lhs: 0x0000_0105,
        rhs: 0x1234_5678,
    };
    let arith_cands = generate_i2s_candidates(&arith_seed, &[cmp_arith], &[], 8);
    let expected = 0x1234_5678u32.wrapping_sub(5).to_be_bytes();
    assert!(arith_cands
        .iter()
        .any(|c| c.kind == I2sMatchKind::ArithDeltaU32 && c.input == expected));

    // Near-match byte slice comparison.
    let near_seed = b"HYPE_payload";
    let cmp_bytes = CmpBytesEvent {
        loc: 3,
        lhs: b"HYPX".to_vec(),
        rhs: b"HYPR".to_vec(),
    };
    let near_cands = generate_i2s_candidates(near_seed, &[], &[cmp_bytes], 8);
    assert!(near_cands.iter().any(|c| c.input.starts_with(b"HYPR")));
}

#[test]
fn grammar_ast_roundtrip_mutation_and_crossover_preserve_validity() -> Result<(), FuzzError> {
    let mut rng = ChaCha20Rng::seed_from_u64(0xCAFE_1234);
    for _ in 0..40 {
        let ast_a = generate_expr(&mut rng, 4);
        let ast_b = generate_expr(&mut rng, 4);

        let parsed_a = parse_expr(&ast_a.to_utf8_bytes())?;
        assert_eq!(parsed_a.pretty_print(), ast_a.pretty_print());

        let mutated = mutate_expr(&ast_a, &mut rng);
        let reparsed_mut = parse_expr(&mutated.to_utf8_bytes())?;
        assert!(reparsed_mut.node_count() >= 1);

        let crossed = crossover_expr(&ast_a, &ast_b, &mut rng);
        let reparsed_cross = parse_expr(&crossed.to_utf8_bytes())?;
        assert!(reparsed_cross.node_count() >= 1);
    }
    Ok(())
}

#[test]
fn tlv_crc32_mutator_maintains_strict_framing_and_checksums() -> Result<(), FuzzError> {
    let mut rng = ChaCha20Rng::seed_from_u64(0xDEAD_5678);
    let mut frame = FramedPacket {
        magic: FRAME_MAGIC,
        version: 2,
        flags: 0x02,
        tlvs: vec![
            TlvRecord {
                tag: 0x01,
                value: vec![0xAA, 0xBB],
            },
            TlvRecord {
                tag: 0x03,
                value: vec![0x80],
            },
        ],
    }
    .encode();

    for _ in 0..35 {
        frame = mutate_tlv_packet_valid_crc(&frame, &mut rng);
        let decoded = FramedPacket::decode_strict(&frame)?;
        assert_eq!(decoded.encode().len(), frame.len());
    }

    // Corrupt a byte, verify strict decode fails, then repair CRC32 cleanly.
    let mut corrupted = frame.clone();
    corrupted[5] ^= 0x01;
    assert!(FramedPacket::decode_strict(&corrupted).is_err());
    assert!(repair_frame_crc32(&mut corrupted));
    assert!(FramedPacket::decode_strict(&corrupted).is_ok());
    Ok(())
}

#[test]
fn ucb1_bandit_adapts_to_best_operator_and_non_stationary_shift() {
    let mut bandit = BanditScheduler::new(0.65, 0.985);
    let mut rng = ChaCha20Rng::seed_from_u64(2026);

    // Phase 1: GrammarAstMutate is uniquely rewarded.
    for _ in 0..250 {
        let op = bandit.select_operator(&mut rng);
        let reward_edges = usize::from(op == MutationOp::GrammarAstMutate);
        bandit.record_reward(op, reward_edges, false);
    }
    let grammar_pulls_p1 = bandit.pulls_for(MutationOp::GrammarAstMutate);
    assert!(grammar_pulls_p1 > 90);

    // Phase 2: Reward shifts to ConcolicAssist (exponential decay adapts).
    let concolic_before = bandit.pulls_for(MutationOp::ConcolicAssist);
    for _ in 0..300 {
        let op = bandit.select_operator(&mut rng);
        let reward_edges = usize::from(op == MutationOp::ConcolicAssist);
        bandit.record_reward(op, reward_edges, false);
    }
    let concolic_after = bandit.pulls_for(MutationOp::ConcolicAssist);
    assert!(concolic_after - concolic_before > 80);

    let stats = bandit.stats();
    assert_eq!(stats.len(), 12);
    assert!(stats.iter().all(|s| s.pulls > 0));
}

#[test]
fn rare_edge_power_schedule_prioritizes_infrequent_edges_and_applies_fatigue() {
    let rare_fresh = compute_rare_edge_energy(6, &[1, 50, 200], 80.0, 0, 32);
    let common_fresh = compute_rare_edge_energy(6, &[120, 180, 240], 80.0, 0, 32);
    let rare_fatigued = compute_rare_edge_energy(6, &[1, 50, 200], 80.0, 16, 32);

    assert!(rare_fresh > common_fresh * 3);
    assert!(rare_fresh > rare_fatigued);
    assert!(rare_fatigued >= 1);
}

#[test]
fn concolic_solver_solves_complex_bitvector_and_multibyte_guards() -> Result<(), FuzzError> {
    let base = vec![0u8; 16];

    // Guard A: ((x0 ^ 0x5A5A1234) + 0x1337) == 0xCAFEBABE (BE)
    let g_a = SymGuard::new(
        10,
        SymExpr::var(0)
            .xor(SymExpr::constant(0x5A5A_1234))
            .add(SymExpr::constant(0x1337)),
        SymPred::Eq,
        SymExpr::constant(0xCAFE_BABE),
        false,
    );
    let p_a = solve_guard(&g_a, &base)?;
    assert_eq!(eval_guard(&g_a, &p_a.patched_input), Some(true));

    // Guard B: Little-endian subtraction + XOR guard on offset 4.
    let g_b = SymGuard::new_le(
        11,
        SymExpr::constant(0x8877_6655)
            .sub(SymExpr::var(4).xor(SymExpr::constant(0x1122_3344))),
        SymPred::Eq,
        SymExpr::constant(0x3322_1100),
        false,
    );
    assert_eq!(g_b.byte_order, ByteOrder::Little);
    let p_b = solve_guard(&g_b, &p_a.patched_input)?;
    assert_eq!(eval_guard(&g_b, &p_b.patched_input), Some(true));
    assert_eq!(eval_guard(&g_a, &p_b.patched_input), Some(true));

    // Guard C: 16-bit masked inequality Ult.
    let g_c = SymGuard::new(
        12,
        SymExpr::var_u16(8).add(SymExpr::constant(0x0100)),
        SymPred::Ult,
        SymExpr::constant(0x0105),
        false,
    );
    let p_c = solve_guard(&g_c, &p_b.patched_input)?;
    assert_eq!(eval_guard(&g_c, &p_c.patched_input), Some(true));

    // Guard D: Negation flipping a taken `Eq` guard into `Ne`.
    let g_d = SymGuard::new(13, SymExpr::var_u8(12), SymPred::Eq, SymExpr::constant(0), true);
    let p_d = solve_negated_guard(&g_d, &p_c.patched_input)?;
    assert_eq!(eval_guard(&g_d, &p_d.patched_input), Some(false));

    // Path synthesis across multiple guards.
    let flips = synthesize_branch_flips(&base, &[g_a, g_b]);
    assert_eq!(flips.len(), 2);
    Ok(())
}

#[test]
fn zeller_ddmin_shrinks_64_byte_failing_input_to_one_minimal_reproducer() {
    let mut input = vec![b'x'; 64];
    input[4] = b'F';
    input[19] = b'A';
    input[33] = b'I';
    input[48] = b'L';
    input[61] = b'!';

    let pred = |buf: &[u8]| -> bool {
        let sig = b"FAIL!";
        let mut pos = 0usize;
        for &b in buf {
            if b == sig[pos] {
                pos += 1;
                if pos == sig.len() {
                    return true;
                }
            }
        }
        false
    };

    let report = ddmin(&input, pred);
    assert_eq!(report.original_len, 64);
    assert_eq!(report.minimized, b"FAIL!");
    assert_eq!(report.minimized_len, 5);
    assert!(report.reduction_pct > 90.0);
    assert!(verify_one_minimal(&report.minimized, pred));
}

#[test]
fn frontier_discovers_framed_protocol_state_desync() -> Result<(), FuzzError> {
    let cfg = FuzzConfig::frontier(0x1001, 2500);
    let report = run_campaign("framed-protocol", &cfg)?;

    assert_eq!(report.target_id, "framed-protocol");
    assert_eq!(report.mode, FuzzMode::FrontierHybrid);
    assert!(report.unique_findings >= 1);
    assert!(report.i2s_hits >= 1);
    assert!(report.unique_edges >= 15);

    let target = build_target("framed-protocol")?;
    let mut trace = ExecutionTrace::new();
    for repro in &report.minimized_reproducers {
        assert_eq!(repro.signature.invariant_id, "PROTO_USE_AFTER_CLOSE_DESYNC");
        trace.reset();
        let outcome = target.execute(&repro.minimized_bytes, &mut trace);
        assert!(matches!(outcome, TargetOutcome::InvariantViolation(_)));
    }
    Ok(())
}

#[test]
fn frontier_discovers_differential_codec_divergence_and_minimizes() -> Result<(), FuzzError> {
    let cfg = FuzzConfig::frontier(0x2002, 2500);
    let report = run_campaign("differential-codec", &cfg)?;

    assert_eq!(report.target_id, "differential-codec");
    assert!(report.unique_findings >= 1);
    assert!(report.i2s_hits >= 1);
    assert!(report.unique_edges >= 14);

    let target = build_target("differential-codec")?;
    let mut trace = ExecutionTrace::new();
    for repro in &report.minimized_reproducers {
        assert_eq!(repro.signature.invariant_id, "CODEC_DIFF_DIVERGENCE");
        assert!(repro.minimized_len <= repro.original_len);
        assert!(repro.minimized_len <= 16);
        trace.reset();
        let outcome = target.execute(&repro.minimized_bytes, &mut trace);
        assert!(matches!(outcome, TargetOutcome::InvariantViolation(_)));
    }
    Ok(())
}

#[test]
fn frontier_discovers_expr_grammar_optimizer_equivalence_bug() -> Result<(), FuzzError> {
    let cfg = FuzzConfig::frontier(0x3003, 2500);
    let report = run_campaign("expr-grammar", &cfg)?;

    assert_eq!(report.target_id, "expr-grammar");
    assert!(report.unique_findings >= 1);
    assert!(report.unique_edges >= 25);

    let target = build_target("expr-grammar")?;
    let mut trace = ExecutionTrace::new();
    for repro in &report.minimized_reproducers {
        assert_eq!(repro.signature.invariant_id, "EXPR_OPT_EQUIVALENCE_BUG");
        assert!(repro.minimized_len <= repro.original_len);
        trace.reset();
        let outcome = target.execute(&repro.minimized_bytes, &mut trace);
        assert!(matches!(outcome, TargetOutcome::InvariantViolation(_)));
    }
    Ok(())
}

#[test]
fn frontier_solves_all_five_concolic_gates_and_checksum() -> Result<(), FuzzError> {
    let cfg = FuzzConfig::frontier(0x4004, 1500);
    let report = run_campaign("concolic-gate", &cfg)?;

    assert_eq!(report.target_id, "concolic-gate");
    assert!(report.unique_findings >= 1);
    assert!(report.concolic_solves >= 5);

    let target = build_target("concolic-gate")?;
    let mut trace = ExecutionTrace::new();
    for repro in &report.minimized_reproducers {
        assert_eq!(repro.signature.invariant_id, "CONCOLIC_DEEP_GATE_REACHED");
        assert_eq!(repro.minimized_len, 20);
        trace.reset();
        let outcome = target.execute(&repro.minimized_bytes, &mut trace);
        assert!(matches!(outcome, TargetOutcome::InvariantViolation(_)));
    }
    Ok(())
}

#[test]
fn comparative_benchmark_frontier_beats_baseline_all_targets() -> Result<(), FuzzError> {
    let bench = run_comparative_benchmark(0xBEEF_CAFE, 3000)?;

    assert_eq!(bench.comparisons.len(), list_target_ids().len());
    assert!(bench.frontier_wins_all_targets);
    assert!(bench.total_frontier_edges > bench.total_baseline_edges * 2);
    assert_eq!(bench.total_baseline_findings, 0);
    assert_eq!(bench.total_frontier_findings, 4);

    for cmp in &bench.comparisons {
        assert!(cmp.frontier.unique_edges > cmp.baseline.unique_edges);
        assert!(cmp.frontier.unique_findings > cmp.baseline.unique_findings);
        assert!(cmp.edge_gain > 0);
        assert!(cmp.finding_gain >= 1);
        assert!(!cmp.frontier.coverage_timeline.is_empty());
        assert_eq!(cmp.frontier.bandit_stats.len(), 12);
    }

    // Verify full comparative report round-trips cleanly through JSON (finite floats only).
    let json = serde_json::to_string(&bench).map_err(ser_err)?;
    let decoded: ComparativeBenchmarkReport = serde_json::from_str(&json).map_err(ser_err)?;
    assert_eq!(decoded.total_frontier_findings, 4);
    assert!(json.contains("framed-protocol"));
    assert!(json.contains("concolic-gate"));
    Ok(())
}

#[test]
fn deterministic_replay_produces_identical_metrics_and_reproducers() -> Result<(), FuzzError> {
    let cfg = FuzzConfig::frontier(0x7777_8888, 1200);
    let r1 = run_campaign("expr-grammar", &cfg)?;
    let r2 = run_campaign("expr-grammar", &cfg)?;

    assert_eq!(r1.executions, r2.executions);
    assert_eq!(r1.unique_edges, r2.unique_edges);
    assert_eq!(r1.corpus_size, r2.corpus_size);
    assert_eq!(r1.findings_count, r2.findings_count);
    assert_eq!(r1.unique_findings, r2.unique_findings);
    assert_eq!(r1.concolic_solves, r2.concolic_solves);
    assert_eq!(r1.i2s_hits, r2.i2s_hits);
    assert_eq!(
        r1.coverage_snapshot.bitmap_blake3,
        r2.coverage_snapshot.bitmap_blake3
    );
    assert_eq!(r1.minimized_reproducers, r2.minimized_reproducers);
    assert_eq!(r1.coverage_timeline, r2.coverage_timeline);
    Ok(())
}

#[test]
fn zero_panic_safety_on_malformed_and_adversarial_inputs() -> Result<(), FuzzError> {
    let mut rng = ChaCha20Rng::seed_from_u64(0x9999_0001);
    let mut adversarial: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x00],
        vec![0xFF; 3],
        vec![0xFF; 4096],
        b"((((((((((((((((((((((((((((((((((((((((((0))))))))))))))))))))))))))))))))))))))))))"
            .to_vec(),
        b"if if if { } else { }".to_vec(),
        b"((2147483647 + 1) / 0)".to_vec(),
        b"((-2147483648) / (-1))".to_vec(),
        b"HYPR\x02\xFF\xFF\xFF\x00\x00\x00\x00".to_vec(),
        b"RLE2\xFE\x00\xFF\xFE\xFF\xFF\xC0\xFF\xFF\xFF".to_vec(),
    ];

    for len in [1usize, 4, 11, 12, 19, 20, 64, 257] {
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        adversarial.push(buf);
    }

    let mut trace = ExecutionTrace::new();
    for &id in list_target_ids() {
        let target = build_target(id)?;
        for payload in &adversarial {
            trace.reset();
            let _outcome = target.execute(payload, &mut trace);
            let _ = parse_expr(payload);
            let _ = FramedPacket::decode_strict(payload);
        }
    }
    Ok(())
}

#[test]
fn invalid_target_and_config_return_typed_errors() {
    assert!(matches!(
        build_target("nonexistent-target"),
        Err(FuzzError::UnknownTarget(_))
    ));
    let zero_exec = FuzzConfig::frontier(1, 0);
    assert!(matches!(
        run_campaign("concolic-gate", &zero_exec),
        Err(FuzzError::InvalidConfig(_))
    ));
    let mut zero_len = FuzzConfig::frontier(1, 10);
    zero_len.max_input_len = 0;
    assert!(matches!(
        run_campaign("concolic-gate", &zero_len),
        Err(FuzzError::InvalidConfig(_))
    ));
    assert!(matches!(
        run_comparative_benchmark(1, 0),
        Err(FuzzError::InvalidConfig(_))
    ));
}

#[test]
fn custom_qa_target_integrates_cleanly_with_engine_and_ddmin() -> Result<(), FuzzError> {
    struct CustomMagicTarget;

    impl QaTarget for CustomMagicTarget {
        fn id(&self) -> &'static str {
            "custom-magic"
        }

        fn description(&self) -> &'static str {
            "Minimal custom QA target testing magic prefix + payload marker"
        }

        fn estimated_edges(&self) -> usize {
            6
        }

        fn initial_seeds(&self) -> Vec<Vec<u8>> {
            vec![b"0000_padding_bytes_0000".to_vec()]
        }

        fn execute(&self, input: &[u8], trace: &mut ExecutionTrace) -> TargetOutcome {
            trace.record_branch(10);
            if input.len() < 4 {
                trace.record_branch(11);
                return TargetOutcome::Ok;
            }
            let got = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
            let want = 0x5141_3031; // "QA01"
            trace.record_cmp_u32(12, got, want);
            if got != want {
                trace.record_branch(13);
                return TargetOutcome::Ok;
            }
            trace.record_branch(14);
            TargetOutcome::InvariantViolation(FindingSignature {
                target_id: self.id().to_string(),
                invariant_id: "CUSTOM_MAGIC_HIT".to_string(),
                summary: "Custom target magic reached".to_string(),
            })
        }
    }

    let cfg = FuzzConfig::frontier(42, 100);
    let report = run_campaign_on_target(&CustomMagicTarget, &cfg)?;
    assert_eq!(report.unique_findings, 1);
    assert!(report.i2s_hits >= 1);
    let repro = report
        .minimized_reproducers
        .first()
        .ok_or(FuzzError::MinimizationFailed("missing reproducer"))?;
    assert_eq!(repro.minimized_bytes, b"QA01");
    assert_eq!(repro.minimized_len, 4);
    assert!(repro.reduction_pct > 80.0);
    Ok(())
}

#[test]
fn concolic_solver_handles_repeated_variable_and_exhaustive_byte_fallback() -> Result<(), FuzzError>
{
    // Repeated variable x occurs twice: algebraic inversion falls back to interval/bit search.
    // Guard: (x ^ (x & 0x0000_00FF)) == 0x1234_5600 (clears low byte, sets top 3 bytes).
    let base = vec![0u8; 4];
    let repeated_guard = SymGuard::new(
        50,
        SymExpr::var(0)
            .xor(SymExpr::var(0).bitand(SymExpr::constant(0x0000_00FF))),
        SymPred::Eq,
        SymExpr::constant(0x1234_5600),
        false,
    );
    let patch = solve_guard(&repeated_guard, &base)?;
    assert_eq!(patch.method, SolveMethod::IntervalBoundarySearch);
    assert_eq!(eval_guard(&repeated_guard, &patch.patched_input), Some(true));

    // Repeated 8-bit variable triggers exhaustive byte search over 0..=255.
    let byte_guard = SymGuard::new(
        51,
        SymExpr::var_u8(0)
            .add(SymExpr::var_u8(0))
            .xor(SymExpr::constant(0x55)),
        SymPred::Eq,
        SymExpr::constant(0xCF),
        false,
    );
    let byte_patch = solve_guard(&byte_guard, &base)?;
    assert_eq!(byte_patch.method, SolveMethod::ExhaustiveByteSearch);
    assert_eq!(eval_guard(&byte_guard, &byte_patch.patched_input), Some(true));
    Ok(())
}

#[test]
fn ddmin_handles_edge_cases_and_respects_probe_budget() {
    let empty_report = ddmin(&[], |_| true);
    assert_eq!(empty_report.original_len, 0);
    assert_eq!(empty_report.minimized_len, 0);

    let non_repro = ddmin(b"abcdef", |_| false);
    assert_eq!(non_repro.minimized, b"abcdef");
    assert_eq!(non_repro.tests_run, 1);

    let always_true = ddmin(b"X", |_| true);
    assert!(always_true.minimized.is_empty());

    let bounded = ddmin_with_budget(&[b'Z'; 128], 10, |buf| buf.len() >= 10);
    assert!(bounded.tests_run <= 10);
    assert!(bounded.minimized_len >= 10);
}

#[test]
fn multi_seed_comparative_benchmarks_prove_frontier_dominance() -> Result<(), FuzzError> {
    for seed in [2026u64, 0x1111, 0x2222, 0x3333, 0x4444, 0xBEEF_CAFE] {
        let bench = run_comparative_benchmark(seed, 4000)?;
        assert!(bench.frontier_wins_all_targets);
        assert!(bench.total_frontier_edges > bench.total_baseline_edges * 2);
        assert_eq!(bench.total_baseline_findings, 0);
        assert_eq!(bench.total_frontier_findings, 4);
    }
    Ok(())
}
