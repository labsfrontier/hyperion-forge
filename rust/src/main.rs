#![forbid(unsafe_code)]
//! `hyperion-core` CLI and async Axum HTTP/SSE daemon binary.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;
use tracing_subscriber::EnvFilter;

use hyperion_core::{
    serve, CoreError, CoreResult, DecompileSampleRequest, ForgeService,
    FuzzCampaignRequest, ShowcaseReport, ShowcaseRequest,
    VaultVerificationReport, AUTHOR_ATTRIBUTION, DEFAULT_BUDGET, DEFAULT_SEED,
};

/// Hyperion-Forge — Frontier Developer-QA Fuzzer, Universal 3-Frontend SSA
/// Decompiler & RFC 6962 BLAKE3/Ed25519 Cryptographic Audit Vault.
#[derive(Debug, Parser)]
#[command(
    name = "hyperion-core",
    version,
    author = AUTHOR_ATTRIBUTION,
    about = concat!(
        "Hyperion-Forge Rust Core Daemon & CLI ",
        "(qa-fuzzer + universal-decompiler + BLAKE3/Ed25519 vault)"
    )
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the async Axum HTTP/JSON & SSE API daemon.
    Serve {
        /// Socket address to bind (e.g. `127.0.0.1:0` or `127.0.0.1:8088`).
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: String,
    },
    /// Run unified 4-target comparative QA fuzzing + all 5 universal
    /// decompilations and seal everything in the BLAKE3/Ed25519 audit vault.
    Showcase {
        /// Deterministic PRNG seed for fuzzing.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
        /// Fixed execution budget per target and mode.
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
        /// Emit machine-readable JSON instead of the formatted summary table.
        #[arg(long)]
        json: bool,
    },
    /// Execute a single developer-QA fuzzing campaign.
    Fuzz {
        /// Target ID (`framed-protocol`, `differential-codec`, `expr-grammar`,
        /// or `concolic-gate`).
        #[arg(long)]
        target: String,
        /// Fuzzing mode (`frontier_hybrid` or `baseline_random`).
        #[arg(long, default_value = "frontier_hybrid")]
        mode: String,
        /// Deterministic PRNG seed.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
        /// Total execution budget.
        #[arg(long, default_value_t = DEFAULT_BUDGET)]
        budget: usize,
        /// Emit full JSON campaign report.
        #[arg(long)]
        json: bool,
    },
    /// Decompile a built-in universal showcase program (`wasm`, `stack_bc`,
    /// or `reg_bc`) with MBA deobfuscation and equivalence proof.
    Decompile {
        /// Showcase sample ID (`wasm_mba_checksum`, `regbc_obfuscated_auth`,
        /// `stackbc_switch_dispatcher`, `wasm_fibonacci_loop`,
        /// `regbc_nested_diamond`).
        #[arg(long)]
        sample: String,
        /// Emit full JSON decompilation report.
        #[arg(long)]
        json: bool,
    },
    /// Seal live fuzzing & decompilation proofs into the BLAKE3/Ed25519 vault,
    /// verify inclusion/consistency/signature, and prove tamper rejection.
    VerifyVault {
        /// Deterministic seed for the audit self-check.
        #[arg(long, default_value_t = DEFAULT_SEED)]
        seed: u64,
        /// Emit JSON audit verification output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct VaultSelfCheckOutput {
    author: &'static str,
    clean_verification: VaultVerificationReport,
    tamper_detected: bool,
    tamper_error_count: usize,
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    match dispatch(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

async fn dispatch(cli: Cli) -> CoreResult<()> {
    match cli.command {
        Commands::Serve { bind } => {
            let service = ForgeService::new();
            serve(&bind, service).await
        }
        Commands::Showcase { seed, budget, json } => {
            let service = ForgeService::with_deterministic_seed(seed);
            let report = service.run_showcase(&ShowcaseRequest {
                seed: Some(seed),
                budget: Some(budget),
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_showcase_summary(&report);
            }
            Ok(())
        }
        Commands::Fuzz {
            target,
            mode,
            seed,
            budget,
            json,
        } => {
            let service = ForgeService::with_deterministic_seed(seed);
            let resp = service.run_fuzz_campaign(&FuzzCampaignRequest {
                target_id: target,
                mode: Some(mode),
                seed: Some(seed),
                budget: Some(budget),
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let r = &resp.report;
                println!(
                    "HYPERION-FORGE FUZZ // {} [{:?}] by {}",
                    r.target_id, r.mode, AUTHOR_ATTRIBUTION
                );
                println!(
                    "  edges: {}/{} ({:.1}%) | execs: {} ({:.0}/s) | \
                     findings: {} | i2s: {} | concolic: {}",
                    r.unique_edges,
                    r.total_possible_edges,
                    r.coverage_pct,
                    r.executions,
                    r.execs_per_sec,
                    r.unique_findings,
                    r.i2s_hits,
                    r.concolic_solves,
                );
                for repro in &r.minimized_reproducers {
                    println!(
                        "  reproducer: {} ({} -> {} B, -{:.1}%) hex={}",
                        repro.signature.invariant_id,
                        repro.original_len,
                        repro.minimized_len,
                        repro.reduction_pct,
                        repro.minimized_hex,
                    );
                }
                println!(
                    "  vault: leaf #{} | root={} | sig={}..",
                    resp.vault_receipt.leaf_index,
                    resp.vault_receipt.root_hash_hex,
                    &resp.vault_receipt.signature_hex
                        [..resp.vault_receipt.signature_hex.len().min(24)],
                );
            }
            Ok(())
        }
        Commands::Decompile { sample, json } => {
            let service = ForgeService::with_deterministic_seed(DEFAULT_SEED);
            let resp = service.decompile_sample(&DecompileSampleRequest {
                sample_id: sample,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let r = &resp.report;
                println!(
                    "HYPERION-FORGE DECOMPILE // {} [{}] by {}",
                    r.function_name, resp.frontend_label, AUTHOR_ATTRIBUTION
                );
                println!(
                    "  insts: {} -> {} (-{:.1}%) | blocks: {} -> {} | \
                     mba: {} | opaque: {} | goto: {} | equiv: {} ({} vectors)",
                    r.metrics.insts_before,
                    r.metrics.insts_after,
                    resp.inst_reduction_pct,
                    r.metrics.blocks_before,
                    r.metrics.blocks_after,
                    r.metrics.mba_patterns_collapsed,
                    r.metrics.opaque_predicates_eliminated,
                    r.goto_count,
                    r.equivalence.passed,
                    r.equivalence.vectors_tested,
                );
                println!("--- Pseudo-Rust ---\n{}", r.pseudo_rust);
                println!("--- Pseudo-C ---\n{}", r.pseudo_c);
                println!(
                    "  vault: leaf #{} | root={}",
                    resp.vault_receipt.leaf_index,
                    resp.vault_receipt.root_hash_hex,
                );
            }
            Ok(())
        }
        Commands::VerifyVault { seed, json } => run_verify_vault(seed, json),
    }
}

fn run_verify_vault(seed: u64, json: bool) -> CoreResult<()> {
    let service = ForgeService::with_deterministic_seed(seed);
    let _ = service.decompile_sample(&DecompileSampleRequest {
        sample_id: "wasm_mba_checksum".to_string(),
    })?;
    let _ = service.run_fuzz_campaign(&FuzzCampaignRequest {
        target_id: "concolic-gate".to_string(),
        mode: Some("frontier_hybrid".to_string()),
        seed: Some(seed),
        budget: Some(500),
    })?;

    let clean = service.verify_vault()?;
    if !clean.valid {
        return Err(CoreError::Vault(format!(
            "clean vault verification failed: {:?}",
            clean.errors
        )));
    }

    service.inject_vault_tamper_for_test(0, b"tampered-audit-leaf".to_vec())?;
    let tampered = service.verify_vault()?;
    let tamper_detected = !tampered.valid && !tampered.root_recomputed_match;
    if !tamper_detected {
        let msg = "tamper detection self-check failed to reject mutated leaf";
        return Err(CoreError::Vault(msg.to_string()));
    }

    if json {
        let out = VaultSelfCheckOutput {
            author: AUTHOR_ATTRIBUTION,
            clean_verification: clean,
            tamper_detected,
            tamper_error_count: tampered.errors.len(),
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("HYPERION-FORGE AUDIT VAULT VERIFY // {AUTHOR_ATTRIBUTION}");
        println!(
            "  clean_valid={} | tree_size={} | verified_leaves={} | \
             sig={} | root_match={} | inclusion={} | consistency={}",
            clean.valid,
            clean.tree_size,
            clean.verified_leaves,
            clean.signature_valid,
            clean.root_recomputed_match,
            clean.all_inclusion_proofs_valid,
            clean.consistency_proof_valid,
        );
        println!("  root_hash_hex={}", clean.root_hash_hex);
        println!("  public_key_hex={}", clean.public_key_hex);
        println!(
            "  tamper_self_check=PASS (detected {} cryptographic mismatches)",
            tampered.errors.len()
        );
    }
    Ok(())
}

fn print_showcase_summary(report: &ShowcaseReport) {
    let k = &report.kpi;
    println!("==========================================================================");
    println!("HYPERION-FORGE UNIFIED SHOWCASE // {}", report.author);
    println!(
        "seed={} | budget={} | duration={} ms",
        report.seed, report.budget_execs, report.duration_ms
    );
    println!("==========================================================================");
    println!(
        "[QA-FUZZER] Baseline {} edges ({}/4 findings) vs \
         Frontier {} edges ({}/4 findings) -> {:.2}x gain | peak {:.0} exec/s",
        k.baseline_total_edges,
        k.baseline_findings,
        k.frontier_total_edges,
        k.frontier_findings,
        k.frontier_coverage_gain_ratio,
        k.peak_execs_per_sec,
    );
    for cmp in &report.fuzz_compare.benchmark.comparisons {
        println!(
            "  - {:<18} base={:>2} ({:>5.1}%, {} find) | \
             frontier={:>2} ({:>5.1}%, {} find, {:.0}/s)",
            cmp.target_id,
            cmp.baseline.unique_edges,
            cmp.baseline.coverage_pct,
            cmp.baseline.unique_findings,
            cmp.frontier.unique_edges,
            cmp.frontier.coverage_pct,
            cmp.frontier.unique_findings,
            cmp.frontier.execs_per_sec,
        );
    }
    println!(
        "[DECOMPILER] {}/5 samples | avg -{:.1}% insts | MBA={} | opaque={} | goto={} | equiv={}",
        k.decompiled_samples,
        k.avg_inst_reduction_pct,
        k.total_mba_collapsed,
        k.total_opaque_eliminated,
        k.total_goto_count,
        k.all_semantic_equivalent,
    );
    for item in &report.decompile_all.items {
        let r = &item.report;
        println!(
            "  - {:<25} [{:<8}] insts {:>2}->{:<2} (-{:>4.1}%) \
             mba={:<2} opaque={} goto={} equiv={}",
            r.function_name,
            item.frontend_label,
            r.metrics.insts_before,
            r.metrics.insts_after,
            item.inst_reduction_pct,
            r.metrics.mba_patterns_collapsed,
            r.metrics.opaque_predicates_eliminated,
            r.goto_count,
            r.equivalence.passed,
        );
    }
    println!(
        "[AUDIT VAULT] valid={} | leaves={} | root={}",
        k.vault_valid,
        k.vault_tree_size,
        report.vault_verification.root_hash_hex,
    );
}
