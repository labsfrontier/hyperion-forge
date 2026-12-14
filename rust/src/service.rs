//! Core stateful orchestration service uniting `qa-fuzzer`,
//! `universal-decompiler`, the BLAKE3/Ed25519 [`AuditVault`], and live SSE
//! telemetry broadcasting.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use chrono::Utc;
use serde::Serialize;
use tokio::sync::broadcast;

use qa_fuzzer::{
    build_target, list_target_ids, run_campaign, run_comparative_benchmark,
    CampaignReport, ComparativeBenchmarkReport, FuzzConfig, FuzzMode,
};
use universal_decompiler::{
    all_samples, decompile, decompile_with_vectors, sample_by_id,
    DecompileReport, FrontendKind,
};

use crate::error::{CoreError, CoreResult};
use crate::model::{
    decode_bytecode_hex, parse_frontend_kind, parse_fuzz_mode, resolve_budget,
    DecompileAllResponse, DecompileCustomRequest, DecompileItemResponse,
    DecompileSampleInfo, DecompileSampleRequest, DecompileSamplesResponse,
    FuzzCampaignRequest, FuzzCampaignResponse, FuzzCompareRequest,
    FuzzCompareResponse, FuzzTargetInfo, FuzzTargetsResponse, HealthResponse,
    ResetResponse, ShowcaseKpi, ShowcaseReport, ShowcaseRequest, StreamEvent,
    AUTHOR_ATTRIBUTION, DEFAULT_SEED,
};
use crate::vault::{AuditVault, VaultEntryReceipt, VaultVerificationReport};

const STREAM_CHANNEL_CAPACITY: usize = 256;

#[derive(Serialize)]
struct ReproducerSealPayload<'a> {
    target_id: &'a str,
    invariant_id: &'a str,
    input_blake3: &'a str,
    minimized_len: usize,
    reduction_pct: f64,
}

#[derive(Serialize)]
struct CampaignSealPayload<'a> {
    target_id: &'a str,
    mode: FuzzMode,
    executions: usize,
    unique_edges: usize,
    unique_findings: usize,
    bitmap_blake3: &'a str,
}

#[derive(Serialize)]
struct CompareSealPayload {
    seed: u64,
    budget_execs: usize,
    total_baseline_edges: usize,
    total_frontier_edges: usize,
    total_baseline_findings: usize,
    total_frontier_findings: usize,
    frontier_wins_all_targets: bool,
}

#[derive(Serialize)]
struct DecompileSealPayload<'a> {
    sample_id: Option<&'a str>,
    frontend: &'a str,
    function_name: &'a str,
    bytecode_blake3: &'a str,
    insts_before: usize,
    insts_after: usize,
    mba_patterns_collapsed: usize,
    opaque_predicates_eliminated: usize,
    goto_count: usize,
    equivalence_passed: bool,
    vectors_tested: usize,
}

#[derive(Serialize)]
struct DecompileAllSealPayload {
    total_samples: usize,
    all_verified_ssa: bool,
    all_goto_free: bool,
    all_equivalent: bool,
    avg_inst_reduction_pct: f64,
    total_mba_collapsed: usize,
    total_opaque_eliminated: usize,
}

#[derive(Serialize)]
struct ShowcaseSealPayload<'a> {
    author: &'a str,
    seed: u64,
    budget_execs: usize,
    frontier_total_edges: usize,
    baseline_total_edges: usize,
    frontier_findings: usize,
    decompiled_samples: usize,
    total_mba_collapsed: usize,
    total_goto_count: usize,
    all_semantic_equivalent: bool,
}

/// Shared application state for the `hyperion-core` daemon and CLI.
#[derive(Clone)]
pub struct ForgeService {
    vault: Arc<Mutex<AuditVault>>,
    events_tx: broadcast::Sender<StreamEvent>,
    started_at: Instant,
}

impl Default for ForgeService {
    fn default() -> Self {
        Self::new()
    }
}

impl ForgeService {
    /// Creates a new service backed by an OS-entropy Ed25519 audit vault.
    #[must_use]
    pub fn new() -> Self {
        Self::with_vault(AuditVault::new_random())
    }

    /// Creates a new service with a deterministic Ed25519 vault seed.
    #[must_use]
    pub fn with_deterministic_seed(seed: u64) -> Self {
        Self::with_vault(AuditVault::from_deterministic_seed(seed))
    }

    /// Creates a new service wrapping an existing [`AuditVault`].
    #[must_use]
    pub fn with_vault(vault: AuditVault) -> Self {
        let (events_tx, _) = broadcast::channel(STREAM_CHANNEL_CAPACITY);
        Self {
            vault: Arc::new(Mutex::new(vault)),
            events_tx,
            started_at: Instant::now(),
        }
    }

    /// Subscribes to live [`StreamEvent`] notifications.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<StreamEvent> {
        self.events_tx.subscribe()
    }

    /// Constructs an immediate connection snapshot event for new SSE subscribers.
    pub fn connected_event(&self) -> CoreResult<StreamEvent> {
        let (tree_size, root_hex) = self.vault_snapshot()?;
        Ok(StreamEvent {
            event_type: "vault".to_string(),
            timestamp_utc: Utc::now().to_rfc3339(),
            summary: format!("SSE telemetry connected (tree_size={tree_size})"),
            subject_id: "stream".to_string(),
            vault_tree_size: tree_size,
            vault_root_hex: root_hex,
        })
    }

    /// Returns service health and current audit vault summary.
    pub fn health(&self) -> CoreResult<HealthResponse> {
        let samples = all_samples()?;
        let vault = self.lock_vault()?;
        let elapsed_ms = self.started_at.elapsed().as_millis();
        let uptime_ms = u64::try_from(elapsed_ms).unwrap_or(u64::MAX);
        Ok(HealthResponse {
            status: "ok".to_string(),
            service: "hyperion-core".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            author: AUTHOR_ATTRIBUTION.to_string(),
            fuzz_targets: list_target_ids().len(),
            decompile_samples: samples.len(),
            vault_tree_size: vault.tree_size(),
            vault_root_hex: vault.root_hash_hex(),
            vault_public_key_hex: vault.public_key_hex(),
            uptime_ms,
        })
    }

    /// Lists all 4 built-in developer-QA fuzz targets and their metadata.
    pub fn list_fuzz_targets(&self) -> CoreResult<FuzzTargetsResponse> {
        let mut targets = Vec::with_capacity(list_target_ids().len());
        for &target_id in list_target_ids() {
            let target = build_target(target_id)?;
            targets.push(FuzzTargetInfo {
                id: target.id().to_string(),
                description: target.description().to_string(),
                estimated_edges: target.estimated_edges(),
                initial_seed_count: target.initial_seeds().len(),
                dictionary_tokens: target.dictionary().len(),
            });
        }
        Ok(FuzzTargetsResponse { targets })
    }

    /// Executes a single fuzzing campaign and seals results + reproducers in the vault.
    pub fn run_fuzz_campaign(&self, req: &FuzzCampaignRequest) -> CoreResult<FuzzCampaignResponse> {
        let mode = parse_fuzz_mode(req.mode.as_deref())?;
        let seed = req.seed.unwrap_or(DEFAULT_SEED);
        let budget = resolve_budget(req.budget)?;
        let cfg = match mode {
            FuzzMode::BaselineRandom => FuzzConfig::baseline(seed, budget),
            FuzzMode::FrontierHybrid => FuzzConfig::frontier(seed, budget),
        };
        let mut report = run_campaign(&req.target_id, &cfg)?;
        sanitize_campaign_report(&mut report);
        let receipt = self.seal_campaign_report(&report)?;
        self.emit_event(
            "fuzz",
            &report.target_id,
            format!(
                "{} [{:?}]: {} edges ({:.1}%), {} findings, {:.0} exec/s",
                report.target_id,
                report.mode,
                report.unique_edges,
                report.coverage_pct,
                report.unique_findings,
                report.execs_per_sec,
            ),
            receipt.tree_size,
            &receipt.root_hash_hex,
        );
        self.emit_vault_seal_event(&receipt);
        Ok(FuzzCampaignResponse {
            report,
            vault_receipt: receipt,
        })
    }

    /// Runs the 4-target BaselineRandom vs FrontierHybrid benchmark and seals it.
    pub fn run_fuzz_compare(&self, req: &FuzzCompareRequest) -> CoreResult<FuzzCompareResponse> {
        let seed = req.seed.unwrap_or(DEFAULT_SEED);
        let budget = resolve_budget(req.budget)?;
        let mut benchmark = run_comparative_benchmark(seed, budget)?;
        sanitize_benchmark(&mut benchmark);
        let response = self.seal_comparative_benchmark(benchmark)?;
        self.emit_event(
            "compare",
            "all_targets",
            format!(
                "Baseline {} edges ({} findings) vs Frontier {} edges ({} findings, {:.2}x)",
                response.benchmark.total_baseline_edges,
                response.benchmark.total_baseline_findings,
                response.benchmark.total_frontier_edges,
                response.benchmark.total_frontier_findings,
                response.coverage_gain_ratio,
            ),
            response.vault_receipt.tree_size,
            &response.vault_receipt.root_hash_hex,
        );
        self.emit_vault_seal_event(&response.vault_receipt);
        Ok(response)
    }

    /// Lists all 5 built-in universal decompiler showcase programs.
    pub fn list_decompile_samples(&self) -> CoreResult<DecompileSamplesResponse> {
        let raw_samples = all_samples()?;
        let samples = raw_samples
            .into_iter()
            .map(|s| {
                let digest = hex::encode(blake3::hash(&s.bytecode).as_bytes());
                DecompileSampleInfo {
                    id: s.id,
                    title: s.title,
                    description: s.description,
                    frontend: s.frontend.as_str().to_string(),
                    bytecode_len: s.bytecode.len(),
                    bytecode_hex: hex::encode(&s.bytecode),
                    bytecode_blake3: digest,
                    test_vector_count: s.test_vectors.len(),
                }
            })
            .collect();
        Ok(DecompileSamplesResponse { samples })
    }

    /// Decompiles a single showcase program by ID and seals its equivalence proof.
    pub fn decompile_sample(
        &self,
        req: &DecompileSampleRequest,
    ) -> CoreResult<DecompileItemResponse> {
        let sample = sample_by_id(&req.sample_id)?;
        let report = decompile_with_vectors(
            sample.frontend,
            &sample.bytecode,
            &sample.test_vectors,
        )?;
        let item = self.seal_decompile_report(
            Some(sample.id),
            sample.title,
            sample.description,
            report,
        )?;
        self.emit_event(
            "decompile",
            item.sample_id.as_deref().unwrap_or("sample"),
            format!(
                "{} [{}]: insts {}->{} (-{:.1}%), mba={}, opaque={}, goto={}, equiv={}",
                item.report.function_name,
                item.frontend_label,
                item.report.metrics.insts_before,
                item.report.metrics.insts_after,
                item.inst_reduction_pct,
                item.report.metrics.mba_patterns_collapsed,
                item.report.metrics.opaque_predicates_eliminated,
                item.report.goto_count,
                item.report.equivalence.passed,
            ),
            item.vault_receipt.tree_size,
            &item.vault_receipt.root_hash_hex,
        );
        self.emit_vault_seal_event(&item.vault_receipt);
        Ok(item)
    }

    /// Decompiles all 5 showcase programs across `wasm`, `stack_bc`, and `reg_bc`.
    pub fn decompile_all_samples(&self) -> CoreResult<DecompileAllResponse> {
        let samples = all_samples()?;
        let mut items = Vec::with_capacity(samples.len());
        let mut all_verified_ssa = true;
        let mut all_goto_free = true;
        let mut all_equivalent = true;
        let mut reduction_sum = 0.0_f64;
        let mut total_mba_collapsed = 0usize;
        let mut total_opaque_eliminated = 0usize;
        let mut total_dead_insts_removed = 0usize;

        for sample in samples {
            let report = decompile_with_vectors(
                sample.frontend,
                &sample.bytecode,
                &sample.test_vectors,
            )?;
            let item = self.seal_decompile_report(
                Some(sample.id),
                sample.title,
                sample.description,
                report,
            )?;
            let verified = item.report.ssa_verified_before && item.report.ssa_verified_after;
            all_verified_ssa &= verified;
            all_goto_free &= item.report.goto_count == 0;
            all_equivalent &= item.report.equivalence.passed;
            reduction_sum += item.inst_reduction_pct;
            total_mba_collapsed += item.report.metrics.mba_patterns_collapsed;
            let opaque = item.report.metrics.opaque_predicates_eliminated;
            total_opaque_eliminated += opaque;
            total_dead_insts_removed += item.report.metrics.dead_insts_removed;
            items.push(item);
        }

        let total_samples = items.len();
        let avg_inst_reduction_pct = if total_samples == 0 {
            0.0
        } else {
            reduction_sum / (total_samples as f64)
        };

        let seal_payload = DecompileAllSealPayload {
            total_samples,
            all_verified_ssa,
            all_goto_free,
            all_equivalent,
            avg_inst_reduction_pct,
            total_mba_collapsed,
            total_opaque_eliminated,
        };
        let receipt = {
            let mut vault = self.lock_vault()?;
            vault.append_json(
                "decompile_suite",
                "all_5_samples",
                format!(
                    "{total_samples} programs verified: avg -{avg_inst_reduction_pct:.1}% insts, \
                     {total_mba_collapsed} MBA collapsed, goto_free={all_goto_free}"
                ),
                &seal_payload,
            )?
        };

        self.emit_event(
            "decompile",
            "all_5_samples",
            format!(
                "Decompiled {total_samples}/5: avg -{avg_inst_reduction_pct:.1}% insts, \
                 {total_mba_collapsed} MBA, {total_opaque_eliminated} opaque, \
                 equiv={all_equivalent}"
            ),
            receipt.tree_size,
            &receipt.root_hash_hex,
        );
        self.emit_vault_seal_event(&receipt);

        Ok(DecompileAllResponse {
            total_samples,
            all_verified_ssa,
            all_goto_free,
            all_equivalent,
            avg_inst_reduction_pct,
            total_mba_collapsed,
            total_opaque_eliminated,
            total_dead_insts_removed,
            items,
            vault_receipt: receipt,
        })
    }

    /// Decompiles caller-supplied hex bytecode for any supported frontend.
    pub fn decompile_custom(
        &self,
        req: &DecompileCustomRequest,
    ) -> CoreResult<DecompileItemResponse> {
        let frontend = parse_frontend_kind(&req.frontend)?;
        let bytes = decode_bytecode_hex(&req.bytecode_hex)?;
        let report = decompile(frontend, &bytes)?;
        let label = frontend.as_str();
        let item = self.seal_decompile_report(
            None,
            format!("Custom {label} Bytecode"),
            format!("Caller-supplied bytecode lifted via {label} frontend"),
            report,
        )?;
        self.emit_event(
            "decompile",
            &item.report.function_name,
            format!(
                "Custom {} ({} B): insts {}->{} (-{:.1}%), goto={}, equiv={}",
                label,
                item.report.bytecode_len,
                item.report.metrics.insts_before,
                item.report.metrics.insts_after,
                item.inst_reduction_pct,
                item.report.goto_count,
                item.report.equivalence.passed,
            ),
            item.vault_receipt.tree_size,
            &item.vault_receipt.root_hash_hex,
        );
        self.emit_vault_seal_event(&item.vault_receipt);
        Ok(item)
    }

    /// Executes the full unified showcase: 4-target comparative QA fuzzing +
    /// all 5 universal decompilations + BLAKE3/Ed25519 vault seal & verification.
    pub fn run_showcase(&self, req: &ShowcaseRequest) -> CoreResult<ShowcaseReport> {
        let started = Instant::now();
        let seed = req.seed.unwrap_or(DEFAULT_SEED);
        let budget = resolve_budget(req.budget)?;

        let fuzz_compare = self.run_fuzz_compare(&FuzzCompareRequest {
            seed: Some(seed),
            budget: Some(budget),
        })?;
        let decompile_all = self.decompile_all_samples()?;

        let total_goto_count: usize = decompile_all
            .items
            .iter()
            .map(|item| item.report.goto_count)
            .sum();

        let seal_payload = ShowcaseSealPayload {
            author: AUTHOR_ATTRIBUTION,
            seed,
            budget_execs: budget,
            frontier_total_edges: fuzz_compare.benchmark.total_frontier_edges,
            baseline_total_edges: fuzz_compare.benchmark.total_baseline_edges,
            frontier_findings: fuzz_compare.benchmark.total_frontier_findings,
            decompiled_samples: decompile_all.total_samples,
            total_mba_collapsed: decompile_all.total_mba_collapsed,
            total_goto_count,
            all_semantic_equivalent: decompile_all.all_equivalent,
        };

        let (vault_receipt, vault_verification) = {
            let mut vault = self.lock_vault()?;
            let receipt = vault.append_json(
                "showcase",
                format!("showcase_seed_{seed}"),
                format!(
                    "Unified Hyperion-Forge showcase (seed={seed}, budget={budget}): \
                     Frontier {} edges / {} findings, {} decompiled samples",
                    fuzz_compare.benchmark.total_frontier_edges,
                    fuzz_compare.benchmark.total_frontier_findings,
                    decompile_all.total_samples,
                ),
                &seal_payload,
            )?;
            let verification = vault.verify();
            (receipt, verification)
        };

        let kpi = ShowcaseKpi {
            frontier_coverage_gain_ratio: fuzz_compare.coverage_gain_ratio,
            frontier_total_edges: fuzz_compare.benchmark.total_frontier_edges,
            baseline_total_edges: fuzz_compare.benchmark.total_baseline_edges,
            frontier_findings: fuzz_compare.benchmark.total_frontier_findings,
            baseline_findings: fuzz_compare.benchmark.total_baseline_findings,
            peak_execs_per_sec: fuzz_compare.peak_execs_per_sec,
            decompiled_samples: decompile_all.total_samples,
            avg_inst_reduction_pct: decompile_all.avg_inst_reduction_pct,
            total_mba_collapsed: decompile_all.total_mba_collapsed,
            total_opaque_eliminated: decompile_all.total_opaque_eliminated,
            total_goto_count,
            all_semantic_equivalent: decompile_all.all_equivalent,
            vault_valid: vault_verification.valid,
            vault_tree_size: vault_verification.tree_size,
        };

        let elapsed_ms = started.elapsed().as_millis();
        let duration_ms = u64::try_from(elapsed_ms).unwrap_or(u64::MAX);

        self.emit_event(
            "showcase",
            &format!("seed_{seed}"),
            format!(
                "Showcase complete in {duration_ms} ms: +{:.2}x edges, {}/4 findings, \
                 {}/5 decompiled (avg -{:.1}%), vault_valid={}",
                kpi.frontier_coverage_gain_ratio,
                kpi.frontier_findings,
                kpi.decompiled_samples,
                kpi.avg_inst_reduction_pct,
                kpi.vault_valid,
            ),
            vault_receipt.tree_size,
            &vault_receipt.root_hash_hex,
        );
        self.emit_vault_seal_event(&vault_receipt);

        Ok(ShowcaseReport {
            generated_at_utc: Utc::now().to_rfc3339(),
            author: AUTHOR_ATTRIBUTION.to_string(),
            seed,
            budget_execs: budget,
            duration_ms,
            fuzz_compare,
            decompile_all,
            kpi,
            vault_verification,
            vault_receipt,
        })
    }

    /// Runs full cryptographic verification of the audit vault.
    pub fn verify_vault(&self) -> CoreResult<VaultVerificationReport> {
        let report = {
            let vault = self.lock_vault()?;
            vault.verify()
        };
        self.emit_event(
            "vault",
            "verify",
            format!(
                "Vault verify: valid={}, leaves={}, sig={}, root_match={}, \
                 inclusion={}, consistency={}",
                report.valid,
                report.tree_size,
                report.signature_valid,
                report.root_recomputed_match,
                report.all_inclusion_proofs_valid,
                report.consistency_proof_valid,
            ),
            report.tree_size,
            &report.root_hash_hex,
        );
        Ok(report)
    }

    /// Resets the audit vault to an empty tree with a fresh empty STH.
    pub fn reset(&self) -> CoreResult<ResetResponse> {
        let (tree_size, root_hex, public_key_hex) = {
            let mut vault = self.lock_vault()?;
            vault.reset();
            let size = vault.tree_size();
            let root = vault.root_hash_hex();
            let pk = vault.public_key_hex();
            (size, root, pk)
        };
        self.emit_event(
            "vault",
            "reset",
            "Audit vault reset to empty Merkle tree".to_string(),
            tree_size,
            &root_hex,
        );
        Ok(ResetResponse {
            status: "reset".to_string(),
            vault_tree_size: tree_size,
            vault_root_hex: root_hex,
            vault_public_key_hex: public_key_hex,
        })
    }

    /// Injects an unsealed payload tamper into leaf `index` for security audit tests.
    pub fn inject_vault_tamper_for_test(
        &self,
        index: usize,
        tampered_payload: Vec<u8>,
    ) -> CoreResult<()> {
        let mut vault = self.lock_vault()?;
        vault.inject_tamper_payload(index, tampered_payload)
    }

    fn lock_vault(&self) -> CoreResult<MutexGuard<'_, AuditVault>> {
        self.vault.lock().map_err(|_| CoreError::LockPoisoned)
    }

    fn seal_campaign_report(&self, report: &CampaignReport) -> CoreResult<VaultEntryReceipt> {
        let mut vault = self.lock_vault()?;
        for repro in &report.minimized_reproducers {
            let payload = ReproducerSealPayload {
                target_id: &repro.signature.target_id,
                invariant_id: &repro.signature.invariant_id,
                input_blake3: &repro.input_blake3,
                minimized_len: repro.minimized_len,
                reduction_pct: repro.reduction_pct,
            };
            let _ = vault.append_json(
                "reproducer",
                format!(
                    "{}:{}",
                    repro.signature.target_id, repro.signature.invariant_id
                ),
                format!(
                    "Minimized reproducer {} ({} -> {} B, -{:.1}%)",
                    repro.signature.invariant_id,
                    repro.original_len,
                    repro.minimized_len,
                    repro.reduction_pct,
                ),
                &payload,
            )?;
        }

        let summary_payload = CampaignSealPayload {
            target_id: &report.target_id,
            mode: report.mode,
            executions: report.executions,
            unique_edges: report.unique_edges,
            unique_findings: report.unique_findings,
            bitmap_blake3: &report.coverage_snapshot.bitmap_blake3,
        };
        vault.append_json(
            "fuzz_campaign",
            &report.target_id,
            format!(
                "Campaign {} ({:?}): {} edges, {} unique findings",
                report.target_id,
                report.mode,
                report.unique_edges,
                report.unique_findings,
            ),
            &summary_payload,
        )
    }

    fn seal_comparative_benchmark(
        &self,
        benchmark: ComparativeBenchmarkReport,
    ) -> CoreResult<FuzzCompareResponse> {
        let coverage_gain_ratio = if benchmark.total_baseline_edges == 0 {
            benchmark.total_frontier_edges as f64
        } else {
            (benchmark.total_frontier_edges as f64) / (benchmark.total_baseline_edges as f64)
        };
        let peak_execs_per_sec = benchmark
            .comparisons
            .iter()
            .map(|c| c.frontier.execs_per_sec)
            .fold(0.0_f64, f64::max);

        let vault_receipt = {
            let mut vault = self.lock_vault()?;
            for cmp in &benchmark.comparisons {
                for repro in &cmp.frontier.minimized_reproducers {
                    let payload = ReproducerSealPayload {
                        target_id: &repro.signature.target_id,
                        invariant_id: &repro.signature.invariant_id,
                        input_blake3: &repro.input_blake3,
                        minimized_len: repro.minimized_len,
                        reduction_pct: repro.reduction_pct,
                    };
                    let _ = vault.append_json(
                        "reproducer",
                        format!(
                            "{}:{}",
                            repro.signature.target_id,
                            repro.signature.invariant_id
                        ),
                        format!(
                            "Frontier reproducer {} ({} -> {} B)",
                            repro.signature.invariant_id,
                            repro.original_len,
                            repro.minimized_len,
                        ),
                        &payload,
                    )?;
                }
            }

            let compare_payload = CompareSealPayload {
                seed: benchmark.seed,
                budget_execs: benchmark.budget_execs,
                total_baseline_edges: benchmark.total_baseline_edges,
                total_frontier_edges: benchmark.total_frontier_edges,
                total_baseline_findings: benchmark.total_baseline_findings,
                total_frontier_findings: benchmark.total_frontier_findings,
                frontier_wins_all_targets: benchmark.frontier_wins_all_targets,
            };
            vault.append_json(
                "fuzz_compare",
                format!("compare_seed_{}", benchmark.seed),
                format!(
                    "Baseline {} vs Frontier {} edges ({:.2}x), findings {}/4",
                    benchmark.total_baseline_edges,
                    benchmark.total_frontier_edges,
                    coverage_gain_ratio,
                    benchmark.total_frontier_findings,
                ),
                &compare_payload,
            )?
        };

        Ok(FuzzCompareResponse {
            benchmark,
            coverage_gain_ratio,
            peak_execs_per_sec,
            vault_receipt,
        })
    }

    fn seal_decompile_report(
        &self,
        sample_id: Option<String>,
        title: String,
        description: String,
        report: DecompileReport,
    ) -> CoreResult<DecompileItemResponse> {
        let frontend_label = frontend_as_str(report.frontend).to_string();
        let inst_reduction_pct = report.metrics.inst_reduction_pct();
        let seal_payload = DecompileSealPayload {
            sample_id: sample_id.as_deref(),
            frontend: &frontend_label,
            function_name: &report.function_name,
            bytecode_blake3: &report.bytecode_blake3,
            insts_before: report.metrics.insts_before,
            insts_after: report.metrics.insts_after,
            mba_patterns_collapsed: report.metrics.mba_patterns_collapsed,
            opaque_predicates_eliminated: report
                .metrics
                .opaque_predicates_eliminated,
            goto_count: report.goto_count,
            equivalence_passed: report.equivalence.passed,
            vectors_tested: report.equivalence.vectors_tested,
        };
        let subject = sample_id
            .clone()
            .unwrap_or_else(|| report.function_name.clone());
        let vault_receipt = {
            let mut vault = self.lock_vault()?;
            vault.append_json(
                "decompile",
                subject,
                format!(
                    "Decompile {} [{}]: {}->{} insts (-{:.1}%), equiv={}",
                    report.function_name,
                    frontend_label,
                    report.metrics.insts_before,
                    report.metrics.insts_after,
                    inst_reduction_pct,
                    report.equivalence.passed,
                ),
                &seal_payload,
            )?
        };

        Ok(DecompileItemResponse {
            sample_id,
            title,
            description,
            frontend_label,
            inst_reduction_pct,
            report,
            vault_receipt,
        })
    }

    fn vault_snapshot(&self) -> CoreResult<(usize, String)> {
        let vault = self.lock_vault()?;
        Ok((vault.tree_size(), vault.root_hash_hex()))
    }

    fn emit_vault_seal_event(&self, receipt: &VaultEntryReceipt) {
        self.emit_event(
            "vault",
            &receipt.subject_id,
            format!(
                "Sealed leaf #{} ({}) -> root {}..",
                receipt.leaf_index,
                receipt.kind,
                &receipt.root_hash_hex[..receipt.root_hash_hex.len().min(16)],
            ),
            receipt.tree_size,
            &receipt.root_hash_hex,
        );
    }

    fn emit_event(
        &self,
        event_type: &str,
        subject_id: &str,
        summary: String,
        vault_tree_size: usize,
        vault_root_hex: &str,
    ) {
        let event = StreamEvent {
            event_type: event_type.to_string(),
            timestamp_utc: Utc::now().to_rfc3339(),
            summary,
            subject_id: subject_id.to_string(),
            vault_tree_size,
            vault_root_hex: vault_root_hex.to_string(),
        };
        let _ = self.events_tx.send(event);
    }
}

const fn frontend_as_str(kind: FrontendKind) -> &'static str {
    match kind {
        FrontendKind::Wasm => "wasm",
        FrontendKind::StackBc => "stack_bc",
        FrontendKind::RegBc => "reg_bc",
    }
}

fn sanitize_campaign_report(report: &mut CampaignReport) {
    if !report.execs_per_sec.is_finite() {
        report.execs_per_sec = 0.0;
    }
    if !report.coverage_pct.is_finite() {
        report.coverage_pct = 0.0;
    }
    if !report.coverage_snapshot.coverage_pct.is_finite() {
        report.coverage_snapshot.coverage_pct = 0.0;
    }
    for point in &mut report.coverage_timeline {
        if !point.coverage_pct.is_finite() {
            point.coverage_pct = 0.0;
        }
    }
    for stat in &mut report.bandit_stats {
        if !stat.mean_reward.is_finite() {
            stat.mean_reward = 0.0;
        }
        if !stat.ucb_score.is_finite() {
            stat.ucb_score = 0.0;
        }
    }
    for repro in &mut report.minimized_reproducers {
        if !repro.reduction_pct.is_finite() {
            repro.reduction_pct = 0.0;
        }
    }
}

fn sanitize_benchmark(bench: &mut ComparativeBenchmarkReport) {
    for cmp in &mut bench.comparisons {
        sanitize_campaign_report(&mut cmp.baseline);
        sanitize_campaign_report(&mut cmp.frontier);
        if !cmp.coverage_pct_gain.is_finite() {
            cmp.coverage_pct_gain = 0.0;
        }
    }
}
