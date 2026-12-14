// Package report renders executive HYPERION-FORGE reports in four formats:
// terminal ASCII, GitHub-Flavored Markdown (GFM), structured JSON, and
// zero-external-asset XSS-escaped standalone dark-ops HTML.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"sync"

	"github.com/limitless-mario/hyperion-forge/go/internal/client"
	"github.com/limitless-mario/hyperion-forge/go/internal/orchestrator"
)

var (
	htmlTmplOnce sync.Once
	htmlTmpl     *template.Template
	htmlTmplErr  error
)

func getHTMLTemplate() (*template.Template, error) {
	htmlTmplOnce.Do(func() {
		funcs := template.FuncMap{
			"fmtFloat1": func(v float64) string { return fmt.Sprintf("%.1f", v) },
			"fmtFloat2": func(v float64) string { return fmt.Sprintf("%.2f", v) },
			"fmtRate":   formatRate,
			"shortHex":  shortHex,
			"boolLabel": func(ok bool) string {
				if ok {
					return "PASS"
				}
				return "FAIL"
			},
			"sampleName": sampleLabel,
			"hasPrefix":  strings.HasPrefix,
		}
		htmlTmpl, htmlTmplErr = template.New("hyperion_report").Funcs(funcs).Parse(standaloneHTMLTemplate)
	})
	return htmlTmpl, htmlTmplErr
}

// RenderJSON encodes the ForgeBundle as indented UTF-8 JSON.
func RenderJSON(bundle *orchestrator.ForgeBundle) ([]byte, error) {
	if bundle == nil {
		return nil, errors.New("forge bundle must not be nil")
	}
	copyBundle := *bundle
	if copyBundle.Author == "" {
		copyBundle.Author = client.AuthorAttribution
	}
	if copyBundle.Platform == "" {
		copyBundle.Platform = client.PlatformName
	}
	raw, err := json.MarshalIndent(copyBundle, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal report JSON: %w", err)
	}
	raw = append(raw, '\n')
	return raw, nil
}

// RenderASCII renders a crisp executive terminal showcase report covering
// comparative QA fuzzing, Zeller ddmin reproducers, universal 3-frontend
// decompilation metrics, a featured Pseudo-Rust snippet, optional Go->Rust
// concurrent stress metrics, and the BLAKE3/Ed25519 audit vault seal.
func RenderASCII(bundle *orchestrator.ForgeBundle) (string, error) {
	if bundle == nil {
		return "", errors.New("forge bundle must not be nil")
	}

	author := bundle.Author
	if author == "" {
		author = client.AuthorAttribution
	}
	platform := bundle.Platform
	if platform == "" {
		platform = client.PlatformName
	}

	var b strings.Builder
	hr := strings.Repeat("=", 96)
	sub := strings.Repeat("-", 96)

	b.WriteString(hr + "\n")
	fmt.Fprintf(&b, "  %s // FRONTIER QA FUZZER & UNIVERSAL 3-FRONTEND SSA DECOMPILER\n", platform)
	fmt.Fprintf(&b, "  Author: %s | Control Plane: %s %s (%s)\n", author, client.ControlPlaneName, client.Version, bundle.GoVersion)
	if bundle.Showcase != nil {
		fmt.Fprintf(&b, "  Generated: %s | Seed: %d | Budget: %d execs/mode | Duration: %d ms\n",
			nonEmpty(bundle.GeneratedAtRFC3339, bundle.Showcase.GeneratedAtUTC),
			bundle.Showcase.Seed,
			bundle.Showcase.BudgetExecs,
			bundle.Showcase.DurationMs,
		)
	} else {
		fmt.Fprintf(&b, "  Generated: %s | Engine: %s\n", bundle.GeneratedAtRFC3339, bundle.EngineURL)
	}
	b.WriteString(hr + "\n\n")

	if bundle.Showcase != nil {
		cmp := bundle.Showcase.FuzzCompare
		bench := cmp.Benchmark

		b.WriteString("[1] COMPARATIVE DEVELOPER-QA FUZZING (BaselineRandom vs FrontierHybrid)\n")
		b.WriteString(sub + "\n")
		fmt.Fprintf(&b, "%-20s %-14s %-14s %-9s %-11s %-12s %-5s %-5s\n",
			"TARGET", "BASELINE", "FRONTIER", "GAIN", "FINDINGS", "EXECS/SEC", "I2S", "CONC")
		b.WriteString(sub + "\n")

		var repros []client.MinimizedReproducer
		for _, tc := range bench.Comparisons {
			baseStr := fmt.Sprintf("%d (%.1f%%)", tc.Baseline.UniqueEdges, tc.Baseline.CoveragePct)
			frontStr := fmt.Sprintf("%d (%.1f%%)", tc.Frontier.UniqueEdges, tc.Frontier.CoveragePct)
			gainStr := fmt.Sprintf("+%d", tc.EdgeGain)
			findStr := fmt.Sprintf("%d -> %d", tc.Baseline.UniqueFindings, tc.Frontier.UniqueFindings)
			fmt.Fprintf(&b, "%-20s %-14s %-14s %-9s %-11s %-12s %-5d %-5d\n",
				truncate(tc.TargetID, 20),
				baseStr,
				frontStr,
				gainStr,
				findStr,
				formatRate(tc.Frontier.ExecsPerSec),
				tc.Frontier.I2SHits,
				tc.Frontier.ConcolicSolves,
			)
			repros = append(repros, tc.Frontier.MinimizedReproducers...)
		}
		b.WriteString(sub + "\n")
		fmt.Fprintf(&b, "TOTALS: Baseline=%d edges (%d findings) | Frontier=%d edges (%d findings) | Gain=%.2fx | Peak=%s/s | WinsAll=%v\n\n",
			bench.TotalBaselineEdges,
			bench.TotalBaselineFindings,
			bench.TotalFrontierEdges,
			bench.TotalFrontierFindings,
			cmp.CoverageGainRatio,
			formatRate(cmp.PeakExecsPerSec),
			bench.FrontierWinsAllTargets,
		)

		if len(repros) > 0 {
			b.WriteString("  Zeller ddmin 1-Minimal Reproducers:\n")
			for _, rep := range repros {
				fmt.Fprintf(&b, "  - [%s / %s] %dB -> %dB (%.1f%% shrink) | blake3=%s | hex=%s\n",
					rep.Signature.TargetID,
					rep.Signature.InvariantID,
					rep.OriginalLen,
					rep.MinimizedLen,
					rep.ReductionPct,
					shortHex(rep.InputBlake3, 16),
					truncate(rep.MinimizedHex, 36),
				)
				fmt.Fprintf(&b, "    Invariant: %s\n", rep.Signature.Summary)
			}
			b.WriteString("\n")
		}

		dec := bundle.Showcase.DecompileAll
		b.WriteString("[2] UNIVERSAL 3-FRONTEND SSA DECOMPILER & MBA DEOBFUSCATION (WASM / StackBC / RegBC)\n")
		b.WriteString(sub + "\n")
		fmt.Fprintf(&b, "%-27s %-9s %-12s %-7s %-9s %-5s %-5s %-5s %-6s\n",
			"SAMPLE", "FRONTEND", "INSTS", "DROP%", "BLOCKS", "MBA", "OPQ", "GOTO", "EQUIV")
		b.WriteString(sub + "\n")
		for _, item := range dec.Items {
			m := item.Report.Metrics
			instStr := fmt.Sprintf("%d -> %d", m.InstsBefore, m.InstsAfter)
			blkStr := fmt.Sprintf("%d -> %d", m.BlocksBefore, m.BlocksAfter)
			equiv := "FAIL"
			if item.Report.Equivalence.Passed && item.Report.SSAVerifiedBefore && item.Report.SSAVerifiedAfter {
				equiv = fmt.Sprintf("100%%(%d)", item.Report.Equivalence.VectorsTested)
			}
			fmt.Fprintf(&b, "%-27s %-9s %-12s %5.1f%%  %-9s %-5d %-5d %-5d %-6s\n",
				truncate(sampleLabel(item), 27),
				truncate(item.FrontendLabel, 9),
				instStr,
				item.InstReductionPct,
				blkStr,
				m.MBAPatternsCollapsed,
				m.OpaquePredicatesEliminated,
				item.Report.GotoCount,
				equiv,
			)
		}
		b.WriteString(sub + "\n")
		fmt.Fprintf(&b, "TOTALS: Samples=%d | AvgDrop=%.1f%% | MBA=%d | Opaque=%d | DeadRemoved=%d | GotoFree=%v | AllEquiv=%v\n\n",
			dec.TotalSamples,
			dec.AvgInstReductionPct,
			dec.TotalMBACollapsed,
			dec.TotalOpaqueEliminated,
			dec.TotalDeadInstsRemoved,
			dec.AllGotoFree,
			dec.AllEquivalent,
		)

		if featured := selectFeaturedDecompile(dec.Items); featured != nil {
			fmt.Fprintf(&b, "  Featured Goto-Free Pseudo-Rust (%s / %s):\n", sampleLabel(*featured), featured.FrontendLabel)
			for _, line := range strings.Split(strings.TrimRight(featured.Report.PseudoRust, "\n"), "\n") {
				fmt.Fprintf(&b, "    %s\n", line)
			}
			b.WriteString("\n")
		}
	}

	if bundle.Stress != nil {
		st := bundle.Stress
		b.WriteString("[3] CONCURRENT Go->Rust DECOMPILATION STRESS ENGINE\n")
		b.WriteString(sub + "\n")
		fmt.Fprintf(&b, "  Workers: %d | Requests: %d/%d ok (%d failed) | Wall: %.2f ms | Throughput: %.2f decompilations/sec\n",
			st.Workers, st.SucceededRequests, st.TotalRequests, st.FailedRequests, st.DurationMs, st.DecompilationsPerSec)
		fmt.Fprintf(&b, "  Latency (ms): min=%.3f | mean=%.3f | p50=%.3f | p95=%.3f | p99=%.3f | max=%.3f\n",
			st.MinLatencyMs, st.MeanLatencyMs, st.P50LatencyMs, st.P95LatencyMs, st.P99LatencyMs, st.MaxLatencyMs)
		fmt.Fprintf(&b, "  Correctness:  Semantic Equivalence=%.2f%% (%d/%d) | Zero-Goto=%.2f%% (%d/%d) | SSA Verified=%d\n\n",
			st.EquivalencePassRatePct, st.EquivalencePassedCount, st.SucceededRequests,
			st.ZeroGotoRatePct, st.ZeroGotoCount, st.SucceededRequests,
			st.SSAVerifiedCount)
	}

	vault := resolveVault(bundle)
	b.WriteString("[4] CRYPTOGRAPHIC BLAKE3 / Ed25519 AUDIT VAULT SEAL\n")
	b.WriteString(sub + "\n")
	if vault != nil {
		status := "VERIFIED (TAMPER-EVIDENT SEAL INTACT)"
		if !vault.Valid {
			status = "FAILED (" + strings.Join(vault.Errors, "; ") + ")"
		}
		fmt.Fprintf(&b, "  Status:       %s\n", status)
		fmt.Fprintf(&b, "  Merkle Tree:  %d leaves (%d inclusion proofs verified) | Sig=%v | RootMatch=%v | Consistency=%v\n",
			vault.TreeSize, vault.VerifiedLeaves, vault.SignatureValid, vault.RootRecomputedMatch, vault.ConsistencyProofValid)
		fmt.Fprintf(&b, "  BLAKE3 Root:  %s\n", vault.RootHashHex)
		fmt.Fprintf(&b, "  Ed25519 Pub:  %s\n", vault.PublicKeyHex)
		fmt.Fprintf(&b, "  STH Sig:      %s\n", shortHex(vault.STH.SignatureHex, 64))
	} else {
		b.WriteString("  Status:       UNAVAILABLE (no vault verification attached)\n")
	}
	b.WriteString(hr + "\n")

	return b.String(), nil
}

// RenderMarkdown renders a GitHub-Flavored Markdown (GFM) executive report.
func RenderMarkdown(bundle *orchestrator.ForgeBundle) (string, error) {
	if bundle == nil {
		return "", errors.New("forge bundle must not be nil")
	}

	author := nonEmpty(bundle.Author, client.AuthorAttribution)
	platform := nonEmpty(bundle.Platform, client.PlatformName)

	var b strings.Builder
	fmt.Fprintf(&b, "# %s Executive Verification Report\n\n", platform)
	fmt.Fprintf(&b, "> **Author:** %s  \n", author)
	fmt.Fprintf(&b, "> **Control Plane:** `%s %s` (`%s`)  \n", client.ControlPlaneName, client.Version, bundle.GoVersion)
	fmt.Fprintf(&b, "> **Generated (UTC):** `%s`\n\n", bundle.GeneratedAtRFC3339)

	if bundle.Showcase != nil {
		s := bundle.Showcase
		k := s.KPI

		b.WriteString("## Executive KPI Summary\n\n")
		b.WriteString("| Metric | Value |\n")
		b.WriteString("|---|---|\n")
		fmt.Fprintf(&b, "| Deterministic Seed / Budget | `%d` / `%d` execs per target/mode |\n", s.Seed, s.BudgetExecs)
		fmt.Fprintf(&b, "| Frontier Coverage Gain | **%.2fx** (`%d` vs `%d` edges) |\n", k.FrontierCoverageGainRatio, k.FrontierTotalEdges, k.BaselineTotalEdges)
		fmt.Fprintf(&b, "| QA Invariants Discovered | **%d** Frontier vs **%d** Baseline |\n", k.FrontierFindings, k.BaselineFindings)
		fmt.Fprintf(&b, "| Peak Frontier Throughput | `%s execs/sec` |\n", formatRate(k.PeakExecsPerSec))
		fmt.Fprintf(&b, "| Universal Decompiler Samples | `%d` verified (`goto_count = %d`, 100%% equivalence = `%v`) |\n", k.DecompiledSamples, k.TotalGotoCount, k.AllSemanticEquivalent)
		fmt.Fprintf(&b, "| Avg IR Reduction / MBA / Opaque | **%.1f%%** / `%d` MBA / `%d` opaque predicates |\n", k.AvgInstReductionPct, k.TotalMBACollapsed, k.TotalOpaqueEliminated)
		fmt.Fprintf(&b, "| BLAKE3/Ed25519 Audit Vault | valid=`%v` (`%d` sealed leaves) |\n\n", k.VaultValid, k.VaultTreeSize)

		b.WriteString("## 1. Comparative QA Fuzzing (BaselineRandom vs FrontierHybrid)\n\n")
		b.WriteString("| Target | Baseline Edges | Frontier Edges | Edge Gain | Findings (Base -> Frontier) | Frontier Execs/sec | I2S Hits | Concolic Solves |\n")
		b.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|\n")
		var repros []client.MinimizedReproducer
		for _, tc := range s.FuzzCompare.Benchmark.Comparisons {
			fmt.Fprintf(&b, "| `%s` | %d (%.1f%%) | %d (%.1f%%) | +%d | %d -> %d | %s | %d | %d |\n",
				tc.TargetID,
				tc.Baseline.UniqueEdges, tc.Baseline.CoveragePct,
				tc.Frontier.UniqueEdges, tc.Frontier.CoveragePct,
				tc.EdgeGain,
				tc.Baseline.UniqueFindings, tc.Frontier.UniqueFindings,
				formatRate(tc.Frontier.ExecsPerSec),
				tc.Frontier.I2SHits,
				tc.Frontier.ConcolicSolves,
			)
			repros = append(repros, tc.Frontier.MinimizedReproducers...)
		}
		b.WriteString("\n")

		if len(repros) > 0 {
			b.WriteString("### Zeller `ddmin` Minimized Reproducers\n\n")
			b.WriteString("| Target | Invariant | Shrink (`Original -> Min`) | BLAKE3 | Minimized Hex |\n")
			b.WriteString("|---|---|---:|---|---|\n")
			for _, rep := range repros {
				fmt.Fprintf(&b, "| `%s` | `%s` — %s | `%dB -> %dB` (%.1f%%) | `%s` | `%s` |\n",
					rep.Signature.TargetID,
					rep.Signature.InvariantID,
					escapeMDCell(rep.Signature.Summary),
					rep.OriginalLen,
					rep.MinimizedLen,
					rep.ReductionPct,
					shortHex(rep.InputBlake3, 16),
					truncate(rep.MinimizedHex, 40),
				)
			}
			b.WriteString("\n")
		}

		b.WriteString("## 2. Universal 3-Frontend SSA Decompiler & MBA Deobfuscation\n\n")
		b.WriteString("| Sample | Frontend | Insts (`Before -> After`) | Reduction | Blocks | MBA Collapsed | Opaque Removed | Goto Count | Equivalence |\n")
		b.WriteString("|---|---|---:|---:|---:|---:|---:|---:|---|\n")
		for _, item := range s.DecompileAll.Items {
			m := item.Report.Metrics
			equiv := "FAIL"
			if item.Report.Equivalence.Passed {
				equiv = fmt.Sprintf("PASS (%d vectors)", item.Report.Equivalence.VectorsTested)
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | `%d -> %d` | **%.1f%%** | `%d -> %d` | %d | %d | `%d` | %s |\n",
				sampleLabel(item),
				item.FrontendLabel,
				m.InstsBefore, m.InstsAfter,
				item.InstReductionPct,
				m.BlocksBefore, m.BlocksAfter,
				m.MBAPatternsCollapsed,
				m.OpaquePredicatesEliminated,
				item.Report.GotoCount,
				equiv,
			)
		}
		b.WriteString("\n")

		if featured := selectFeaturedDecompile(s.DecompileAll.Items); featured != nil {
			fmt.Fprintf(&b, "### Featured Goto-Free Output (`%s`)\n\n", sampleLabel(*featured))
			b.WriteString("```rust\n")
			b.WriteString(strings.TrimRight(featured.Report.PseudoRust, "\n"))
			b.WriteString("\n```\n\n")
			b.WriteString("```c\n")
			b.WriteString(strings.TrimRight(featured.Report.PseudoC, "\n"))
			b.WriteString("\n```\n\n")
		}
	}

	if bundle.Stress != nil {
		st := bundle.Stress
		b.WriteString("## 3. Concurrent Go->Rust Decompilation Stress Engine\n\n")
		b.WriteString("| Metric | Value |\n")
		b.WriteString("|---|---|\n")
		fmt.Fprintf(&b, "| Concurrency | `%d` workers x `%d` requests = `%d` total |\n", st.Workers, st.RequestsPerWorker, st.TotalRequests)
		fmt.Fprintf(&b, "| Success / Failure | `%d` succeeded / `%d` failed |\n", st.SucceededRequests, st.FailedRequests)
		fmt.Fprintf(&b, "| Wall Duration / Throughput | `%.2f ms` / **%.2f decompilations/sec** |\n", st.DurationMs, st.DecompilationsPerSec)
		fmt.Fprintf(&b, "| Latency (min / p50 / p95 / p99 / max) | `%.3f` / `%.3f` / `%.3f` / `%.3f` / `%.3f ms` |\n",
			st.MinLatencyMs, st.P50LatencyMs, st.P95LatencyMs, st.P99LatencyMs, st.MaxLatencyMs)
		fmt.Fprintf(&b, "| Semantic Equivalence Pass Rate | **%.2f%%** (`%d/%d`) |\n", st.EquivalencePassRatePct, st.EquivalencePassedCount, st.SucceededRequests)
		fmt.Fprintf(&b, "| Goto-Free Rate (`goto_count == 0`) | **%.2f%%** (`%d/%d`) |\n\n", st.ZeroGotoRatePct, st.ZeroGotoCount, st.SucceededRequests)
	}

	if vault := resolveVault(bundle); vault != nil {
		b.WriteString("## 4. Cryptographic BLAKE3 / Ed25519 Audit Vault Seal\n\n")
		fmt.Fprintf(&b, "- **Verification Status:** `%v` (`%d` leaves, `%d` inclusion proofs verified)\n", vault.Valid, vault.TreeSize, vault.VerifiedLeaves)
		fmt.Fprintf(&b, "- **Checks:** signature=`%v`, root_recomputed=`%v`, inclusion_proofs=`%v`, consistency=`%v`\n",
			vault.SignatureValid, vault.RootRecomputedMatch, vault.AllInclusionProofsValid, vault.ConsistencyProofValid)
		fmt.Fprintf(&b, "- **BLAKE3 Merkle Root:** `%s`\n", vault.RootHashHex)
		fmt.Fprintf(&b, "- **Ed25519 Public Key:** `%s`\n", vault.PublicKeyHex)
		fmt.Fprintf(&b, "- **Ed25519 STH Signature:** `%s`\n", vault.STH.SignatureHex)
	}

	return b.String(), nil
}

type htmlViewModel struct {
	Platform          string
	Author            string
	ControlPlane      string
	Version           string
	GoVersion         string
	GeneratedAt       string
	EngineURL         string
	Showcase          *client.ShowcaseReport
	Reproducers       []client.MinimizedReproducer
	FeaturedDecompile *client.DecompileItemResponse
	Stress            *orchestrator.DecompileStressResult
	StressSamples     []stressSampleRow
	Vault             *client.VaultVerificationReport
}

type stressSampleRow struct {
	SampleID string
	Count    int
}

// RenderHTML renders a standalone, zero-external-asset, XSS-escaped dark-ops HTML
// executive report safe under `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`.
func RenderHTML(bundle *orchestrator.ForgeBundle) (string, error) {
	if bundle == nil {
		return "", errors.New("forge bundle must not be nil")
	}

	tmpl, err := getHTMLTemplate()
	if err != nil {
		return "", fmt.Errorf("parse standalone HTML report template: %w", err)
	}

	vm := htmlViewModel{
		Platform:     nonEmpty(bundle.Platform, client.PlatformName),
		Author:       nonEmpty(bundle.Author, client.AuthorAttribution),
		ControlPlane: client.ControlPlaneName,
		Version:      client.Version,
		GoVersion:    bundle.GoVersion,
		GeneratedAt:  bundle.GeneratedAtRFC3339,
		EngineURL:    bundle.EngineURL,
		Showcase:     bundle.Showcase,
		Stress:       bundle.Stress,
		Vault:        resolveVault(bundle),
	}

	if bundle.Showcase != nil {
		for _, tc := range bundle.Showcase.FuzzCompare.Benchmark.Comparisons {
			vm.Reproducers = append(vm.Reproducers, tc.Frontier.MinimizedReproducers...)
		}
		vm.FeaturedDecompile = selectFeaturedDecompile(bundle.Showcase.DecompileAll.Items)
	}

	if bundle.Stress != nil && len(bundle.Stress.SampleCounts) > 0 {
		keys := make([]string, 0, len(bundle.Stress.SampleCounts))
		for k := range bundle.Stress.SampleCounts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			vm.StressSamples = append(vm.StressSamples, stressSampleRow{
				SampleID: k,
				Count:    bundle.Stress.SampleCounts[k],
			})
		}
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, vm); err != nil {
		return "", fmt.Errorf("execute HTML report template: %w", err)
	}
	return buf.String(), nil
}

func resolveVault(bundle *orchestrator.ForgeBundle) *client.VaultVerificationReport {
	if bundle == nil {
		return nil
	}
	if bundle.VaultCheck != nil {
		return bundle.VaultCheck
	}
	if bundle.Showcase != nil {
		v := bundle.Showcase.VaultVerification
		return &v
	}
	return nil
}

func selectFeaturedDecompile(items []client.DecompileItemResponse) *client.DecompileItemResponse {
	if len(items) == 0 {
		return nil
	}
	for i := range items {
		if items[i].SampleID != nil && *items[i].SampleID == "wasm_mba_checksum" {
			return &items[i]
		}
	}
	return &items[0]
}

func sampleLabel(item client.DecompileItemResponse) string {
	if item.SampleID != nil && *item.SampleID != "" {
		return *item.SampleID
	}
	if item.Report.FunctionName != "" {
		return item.Report.FunctionName
	}
	return item.Title
}

func formatRate(v float64) string {
	switch {
	case v >= 1_000_000:
		return fmt.Sprintf("%.2fM", v/1_000_000)
	case v >= 1_000:
		return fmt.Sprintf("%.1fk", v/1_000)
	default:
		return fmt.Sprintf("%.1f", v)
	}
}

func shortHex(s string, maxLen int) string {
	if len(s) <= maxLen || maxLen <= 3 {
		return s
	}
	return s[:maxLen] + "..."
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen || maxLen <= 3 {
		return s
	}
	return s[:maxLen-3] + "..."
}

func nonEmpty(primary, fallback string) string {
	if strings.TrimSpace(primary) != "" {
		return primary
	}
	return fallback
}

func escapeMDCell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}

const standaloneHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Platform}} — Executive Security &amp; Verification Report</title>
<style>
:root {
  --bg: #050811;
  --panel: #0d1322;
  --panel-alt: #11192d;
  --border: #1e293b;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --amber: #f59e0b;
  --crimson: #f43f5e;
  --sapphire: #38bdf8;
  --emerald: #10b981;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 28px;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  line-height: 1.5;
}
.wrap { max-width: 1200px; margin: 0 auto; }
.banner {
  background: linear-gradient(135deg, #0d1322 0%, #111c33 100%);
  border: 1px solid var(--border);
  border-left: 4px solid var(--amber);
  border-radius: 10px;
  padding: 22px 26px;
  margin-bottom: 22px;
}
.banner h1 { margin: 0 0 6px; font-size: 24px; letter-spacing: 0.04em; color: #f8fafc; }
.meta { color: var(--muted); font-size: 13px; display: flex; flex-wrap: wrap; gap: 16px; }
.badge {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-transform: uppercase;
}
.badge-emerald { background: rgba(16,185,129,0.16); color: var(--emerald); border: 1px solid rgba(16,185,129,0.4); }
.badge-amber { background: rgba(245,158,11,0.16); color: var(--amber); border: 1px solid rgba(245,158,11,0.4); }
.badge-crimson { background: rgba(244,63,94,0.16); color: var(--crimson); border: 1px solid rgba(244,63,94,0.4); }
.badge-sapphire { background: rgba(56,189,248,0.16); color: var(--sapphire); border: 1px solid rgba(56,189,248,0.4); }
.kpis {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 12px;
  margin-bottom: 22px;
}
.kpi {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 16px;
}
.kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
.kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
.c-amber { color: var(--amber); }
.c-crimson { color: var(--crimson); }
.c-sapphire { color: var(--sapphire); }
.c-emerald { color: var(--emerald); }
section {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 20px 22px;
  margin-bottom: 20px;
}
section h2 {
  margin: 0 0 14px;
  font-size: 16px;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--sapphire);
}
section h3.subhead { margin: 18px 0 10px; font-size: 13px; color: var(--amber); text-transform: uppercase; letter-spacing: 0.04em; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { padding: 9px 10px; border-bottom: 1px solid var(--border); text-align: left; }
th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
tr:hover td { background: var(--panel-alt); }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; }
.code-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 14px; margin-top: 14px; }
.code-card { background: #070b16; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
.code-card-head { padding: 8px 12px; background: var(--panel-alt); border-bottom: 1px solid var(--border); font-size: 12px; color: var(--emerald); font-weight: 600; }
pre { margin: 0; padding: 12px 14px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #cbd5e1; }
.vault-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; margin-top: 10px; }
.vault-item { background: #070b16; border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; word-break: break-all; }
.vault-item .label { font-size: 11px; color: var(--muted); text-transform: uppercase; margin-bottom: 4px; }
footer { text-align: center; color: var(--muted); font-size: 12px; margin-top: 24px; }
</style>
</head>
<body>
<div class="wrap">
  <header class="banner">
    <h1>{{.Platform}} // FRONTIER QA FUZZER &amp; UNIVERSAL DECOMPILER REPORT</h1>
    <div class="meta">
      <span><strong>Author:</strong> {{.Author}}</span>
      <span><strong>Control Plane:</strong> {{.ControlPlane}} {{.Version}} ({{.GoVersion}})</span>
      <span><strong>Generated (UTC):</strong> {{.GeneratedAt}}</span>
      {{if .Showcase}}<span><strong>Seed / Budget:</strong> {{.Showcase.Seed}} / {{.Showcase.BudgetExecs}} execs</span>{{end}}
    </div>
  </header>

  {{if .Showcase}}
  <div class="kpis">
    <div class="kpi">
      <div class="kpi-label">Frontier Coverage Gain</div>
      <div class="kpi-val c-amber">{{fmtFloat2 .Showcase.KPI.FrontierCoverageGainRatio}}x</div>
      <div class="mono">{{.Showcase.KPI.FrontierTotalEdges}} vs {{.Showcase.KPI.BaselineTotalEdges}} edges</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">QA Invariants Found</div>
      <div class="kpi-val c-crimson">{{.Showcase.KPI.FrontierFindings}} / {{.Showcase.KPI.BaselineFindings}}</div>
      <div class="mono">Frontier vs Baseline</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Peak Frontier Speed</div>
      <div class="kpi-val c-amber">{{fmtRate .Showcase.KPI.PeakExecsPerSec}}/s</div>
      <div class="mono">in-process executions</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Avg IR Reduction</div>
      <div class="kpi-val c-sapphire">{{fmtFloat1 .Showcase.KPI.AvgInstReductionPct}}%</div>
      <div class="mono">{{.Showcase.KPI.DecompiledSamples}} samples / {{.Showcase.KPI.TotalMBACollapsed}} MBA</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Structured Gotos</div>
      <div class="kpi-val c-emerald">{{.Showcase.KPI.TotalGotoCount}}</div>
      <div class="mono">equiv={{boolLabel .Showcase.KPI.AllSemanticEquivalent}}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Audit Vault Proof</div>
      <div class="kpi-val c-emerald">{{boolLabel .Showcase.KPI.VaultValid}}</div>
      <div class="mono">{{.Showcase.KPI.VaultTreeSize}} BLAKE3/Ed25519 leaves</div>
    </div>
  </div>

  <section>
    <h2>1. Comparative Developer-QA Fuzzing (BaselineRandom vs FrontierHybrid)</h2>
    <table>
      <thead>
        <tr>
          <th>Target</th>
          <th class="num">Baseline Edges</th>
          <th class="num">Frontier Edges</th>
          <th class="num">Edge Gain</th>
          <th class="num">Findings</th>
          <th class="num">Frontier Execs/sec</th>
          <th class="num">I2S Hits</th>
          <th class="num">Concolic</th>
        </tr>
      </thead>
      <tbody>
      {{range .Showcase.FuzzCompare.Benchmark.Comparisons}}
        <tr>
          <td class="mono">{{.TargetID}}</td>
          <td class="num">{{.Baseline.UniqueEdges}} ({{fmtFloat1 .Baseline.CoveragePct}}%)</td>
          <td class="num c-amber"><strong>{{.Frontier.UniqueEdges}}</strong> ({{fmtFloat1 .Frontier.CoveragePct}}%)</td>
          <td class="num c-emerald">+{{.EdgeGain}}</td>
          <td class="num">{{.Baseline.UniqueFindings}} &rarr; <strong class="c-crimson">{{.Frontier.UniqueFindings}}</strong></td>
          <td class="num">{{fmtRate .Frontier.ExecsPerSec}}</td>
          <td class="num">{{.Frontier.I2SHits}}</td>
          <td class="num">{{.Frontier.ConcolicSolves}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>

    {{if .Reproducers}}
    <h3 class="subhead">Zeller ddmin 1-Minimal Reproducers</h3>
    <table>
      <thead>
        <tr>
          <th>Target</th>
          <th>Invariant</th>
          <th class="num">Shrink</th>
          <th>BLAKE3</th>
          <th>Minimized Hex</th>
        </tr>
      </thead>
      <tbody>
      {{range .Reproducers}}
        <tr>
          <td class="mono">{{.Signature.TargetID}}</td>
          <td><span class="badge badge-crimson">{{.Signature.InvariantID}}</span> {{.Signature.Summary}}</td>
          <td class="num mono">{{.OriginalLen}}B &rarr; {{.MinimizedLen}}B ({{fmtFloat1 .ReductionPct}}%)</td>
          <td class="mono">{{shortHex .InputBlake3 16}}</td>
          <td class="mono">{{.MinimizedHex}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
    {{end}}
  </section>

  <section>
    <h2>2. Universal 3-Frontend SSA Decompiler &amp; MBA Deobfuscation</h2>
    <table>
      <thead>
        <tr>
          <th>Sample</th>
          <th>Frontend</th>
          <th class="num">Insts</th>
          <th class="num">Drop %</th>
          <th class="num">Blocks</th>
          <th class="num">MBA</th>
          <th class="num">Opaque</th>
          <th class="num">Goto</th>
          <th>Equivalence</th>
        </tr>
      </thead>
      <tbody>
      {{range .Showcase.DecompileAll.Items}}
        <tr>
          <td class="mono">{{sampleName .}}</td>
          <td><span class="badge badge-sapphire">{{.FrontendLabel}}</span></td>
          <td class="num mono">{{.Report.Metrics.InstsBefore}} &rarr; {{.Report.Metrics.InstsAfter}}</td>
          <td class="num c-emerald"><strong>{{fmtFloat1 .InstReductionPct}}%</strong></td>
          <td class="num mono">{{.Report.Metrics.BlocksBefore}} &rarr; {{.Report.Metrics.BlocksAfter}}</td>
          <td class="num">{{.Report.Metrics.MBAPatternsCollapsed}}</td>
          <td class="num">{{.Report.Metrics.OpaquePredicatesEliminated}}</td>
          <td class="num c-emerald">{{.Report.GotoCount}}</td>
          <td><span class="badge {{if .Report.Equivalence.Passed}}badge-emerald{{else}}badge-crimson{{end}}">{{boolLabel .Report.Equivalence.Passed}} ({{.Report.Equivalence.VectorsTested}})</span></td>
        </tr>
      {{end}}
      </tbody>
    </table>

    {{if .FeaturedDecompile}}
    <div class="code-grid">
      <div class="code-card">
        <div class="code-card-head">Featured Goto-Free Pseudo-Rust — {{sampleName .FeaturedDecompile}}</div>
        <pre>{{.FeaturedDecompile.Report.PseudoRust}}</pre>
      </div>
      <div class="code-card">
        <div class="code-card-head">Featured Goto-Free Pseudo-C — {{sampleName .FeaturedDecompile}}</div>
        <pre>{{.FeaturedDecompile.Report.PseudoC}}</pre>
      </div>
    </div>
    {{end}}
  </section>
  {{end}}

  {{if .Stress}}
  <section>
    <h2>3. Concurrent Go &rarr; Rust Decompilation Stress Benchmark</h2>
    <div class="kpis">
      <div class="kpi">
        <div class="kpi-label">Throughput</div>
        <div class="kpi-val c-emerald">{{fmtFloat2 .Stress.DecompilationsPerSec}}/s</div>
        <div class="mono">{{.Stress.Workers}} workers &times; {{.Stress.RequestsPerWorker}} reqs</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Success Rate</div>
        <div class="kpi-val c-sapphire">{{.Stress.SucceededRequests}}/{{.Stress.TotalRequests}}</div>
        <div class="mono">{{.Stress.FailedRequests}} failed in {{fmtFloat2 .Stress.DurationMs}} ms</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Latency p50 / p95 / p99</div>
        <div class="kpi-val c-amber">{{fmtFloat2 .Stress.P50LatencyMs}} / {{fmtFloat2 .Stress.P95LatencyMs}} / {{fmtFloat2 .Stress.P99LatencyMs}} ms</div>
        <div class="mono">min {{fmtFloat2 .Stress.MinLatencyMs}} ms / max {{fmtFloat2 .Stress.MaxLatencyMs}} ms</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Equivalence &amp; Zero-Goto</div>
        <div class="kpi-val c-emerald">{{fmtFloat2 .Stress.EquivalencePassRatePct}}% / {{fmtFloat2 .Stress.ZeroGotoRatePct}}%</div>
        <div class="mono">SSA verified: {{.Stress.SSAVerifiedCount}}</div>
      </div>
    </div>
  </section>
  {{end}}

  {{if .Vault}}
  <section>
    <h2>4. Cryptographic BLAKE3 / Ed25519 Audit Vault Seal</h2>
    <p>
      <span class="badge {{if .Vault.Valid}}badge-emerald{{else}}badge-crimson{{end}}">{{if .Vault.Valid}}VERIFIED SEAL INTACT{{else}}VERIFICATION FAILED{{end}}</span>
      &nbsp;Tree Size: <strong>{{.Vault.TreeSize}}</strong> | Verified Leaves: <strong>{{.Vault.VerifiedLeaves}}</strong> |
      Ed25519 Sig: <strong>{{boolLabel .Vault.SignatureValid}}</strong> |
      Inclusion Proofs: <strong>{{boolLabel .Vault.AllInclusionProofsValid}}</strong> |
      Consistency: <strong>{{boolLabel .Vault.ConsistencyProofValid}}</strong>
    </p>
    <div class="vault-grid">
      <div class="vault-item">
        <div class="label">RFC 6962 BLAKE3 Merkle Root</div>
        <div class="mono">{{.Vault.RootHashHex}}</div>
      </div>
      <div class="vault-item">
        <div class="label">Ed25519 Verifying Public Key</div>
        <div class="mono">{{.Vault.PublicKeyHex}}</div>
      </div>
      <div class="vault-item">
        <div class="label">Signed Tree Head (STH) Signature</div>
        <div class="mono">{{.Vault.STH.SignatureHex}}</div>
      </div>
    </div>
  </section>
  {{end}}

  <footer>{{.Platform}} — Engineered by {{.Author}} — Standalone Air-Gapped Executive Report</footer>
</div>
</body>
</html>
`
