package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/limitless-mario/hyperion-forge/go/internal/client"
	"github.com/limitless-mario/hyperion-forge/go/internal/orchestrator"
	"github.com/limitless-mario/hyperion-forge/go/internal/webui"
)

func requireLiveRustBinary(t *testing.T) string {
	t.Helper()
	bin, err := client.DiscoverEngineBinary("")
	if err != nil {
		if strings.TrimSpace(os.Getenv("HYPERION_CORE_BIN")) != "" {
			t.Fatalf("HYPERION_CORE_BIN was set but unusable: %v", err)
		}
		t.Skipf("live Rust hyperion-core binary unavailable (%v); build rust/target/release/hyperion-core or set HYPERION_CORE_BIN", err)
	}
	return bin
}

func startLiveEngine(t *testing.T) *client.ManagedEngine {
	t.Helper()
	bin := requireLiveRustBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	managed, err := client.StartManagedEngine(ctx, bin)
	if err != nil {
		t.Fatalf("StartManagedEngine(%s) failed: %v", bin, err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		if err := managed.Stop(stopCtx); err != nil {
			t.Errorf("managed.Stop failed: %v", err)
		}
	})
	return managed
}

func TestE2ELiveRustFullShowcaseAndVault(t *testing.T) {
	managed := startLiveEngine(t)

	orch, err := orchestrator.New(managed.Client())
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	bundle, err := orch.RunFullShowcase(ctx, 2026, 4000)
	if err != nil {
		t.Fatalf("RunFullShowcase failed: %v", err)
	}

	if bundle.Author != client.AuthorAttribution {
		t.Fatalf("author mismatch: got %q", bundle.Author)
	}
	if bundle.Showcase == nil || bundle.VaultCheck == nil {
		t.Fatalf("expected both Showcase and VaultCheck populated")
	}

	bench := bundle.Showcase.FuzzCompare.Benchmark
	if len(bench.Comparisons) != 4 {
		t.Fatalf("expected 4 comparative QA fuzz targets, got %d", len(bench.Comparisons))
	}
	if !bench.FrontierWinsAllTargets {
		t.Fatalf("expected FrontierHybrid to win all 4 targets: baseline=%d frontier=%d",
			bench.TotalBaselineEdges, bench.TotalFrontierEdges)
	}
	if bench.TotalFrontierFindings != 4 {
		t.Fatalf("expected 4 unique Frontier QA findings, got %d (baseline=%d)",
			bench.TotalFrontierFindings, bench.TotalBaselineFindings)
	}
	if bench.TotalFrontierEdges <= bench.TotalBaselineEdges {
		t.Fatalf("expected frontier edges > baseline edges: %d vs %d",
			bench.TotalFrontierEdges, bench.TotalBaselineEdges)
	}

	dec := bundle.Showcase.DecompileAll
	if dec.TotalSamples != 5 || len(dec.Items) != 5 {
		t.Fatalf("expected 5 universal decompiler samples, got %d", dec.TotalSamples)
	}
	if !dec.AllVerifiedSSA || !dec.AllGotoFree || !dec.AllEquivalent {
		t.Fatalf("universal decompiler invariants failed: ssa=%v gotoFree=%v equiv=%v",
			dec.AllVerifiedSSA, dec.AllGotoFree, dec.AllEquivalent)
	}
	for _, item := range dec.Items {
		if item.Report.GotoCount != 0 || strings.Contains(item.Report.PseudoRust, "goto") || strings.Contains(item.Report.PseudoC, "goto") {
			t.Fatalf("sample %v emitted goto", item.SampleID)
		}
		if !item.Report.Equivalence.Passed {
			t.Fatalf("sample %v failed concrete semantic equivalence", item.SampleID)
		}
	}

	v := bundle.VaultCheck
	if !v.Valid || !v.SignatureValid || !v.RootRecomputedMatch || !v.AllInclusionProofsValid || !v.ConsistencyProofValid || v.TreeSize == 0 {
		t.Fatalf("cryptographic BLAKE3/Ed25519 vault verification failed: %+v", v)
	}
}

func TestE2ELiveRustConcurrentDecompileStress(t *testing.T) {
	managed := startLiveEngine(t)

	orch, err := orchestrator.New(managed.Client())
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	stress, err := orch.RunDecompileStress(ctx, 8, 10)
	if err != nil {
		t.Fatalf("RunDecompileStress failed: %v", err)
	}
	t.Logf("Live Go->Rust Concurrent Decompile Stress: %d/%d ok in %.2f ms (%.2f decompilations/sec | p50=%.3fms p95=%.3fms p99=%.3fms | equiv=%.2f%% | zero_goto=%.2f%%)",
		stress.SucceededRequests, stress.TotalRequests, stress.DurationMs, stress.DecompilationsPerSec,
		stress.P50LatencyMs, stress.P95LatencyMs, stress.P99LatencyMs,
		stress.EquivalencePassRatePct, stress.ZeroGotoRatePct)

	if stress.TotalRequests != 80 || stress.SucceededRequests != 80 || stress.FailedRequests != 0 {
		t.Fatalf("stress failure: %+v", stress)
	}
	if !stress.AllEquivalent || stress.EquivalencePassedCount != 80 {
		t.Fatalf("expected 100%% semantic equivalence under concurrent load: %+v", stress)
	}
	if !stress.AllZeroGoto || stress.ZeroGotoCount != 80 {
		t.Fatalf("expected 100%% goto_count==0 under concurrent load: %+v", stress)
	}
	if stress.SSAVerifiedCount != 80 {
		t.Fatalf("expected 80/80 SSA verifications, got %d", stress.SSAVerifiedCount)
	}
	if stress.DecompilationsPerSec <= 0 {
		t.Fatalf("expected positive decompilation throughput, got %v", stress.DecompilationsPerSec)
	}
	if len(stress.SampleCounts) != len(orchestrator.StressSampleIDs) {
		t.Fatalf("expected all 5 showcase samples exercised, got %v", stress.SampleCounts)
	}
}

func TestE2ELiveRustCustomWasmHexDecompile(t *testing.T) {
	managed := startLiveEngine(t)
	cli := managed.Client()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Valid minimal WebAssembly 1.0 module:
	// (module (func (export "add_pair") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add))
	minimalWasmHex := "0061736d01000000" +
		"01070160027f7f017f" +
		"03020100" +
		"070c01086164645f706169720000" +
		"0a09010700200020016a0b"

	res, err := cli.DecompileCustom(ctx, "wasm", minimalWasmHex)
	if err != nil {
		t.Fatalf("DecompileCustom(.wasm) failed: %v", err)
	}
	if res.SampleID != nil {
		t.Fatalf("expected nil sample_id for custom bytecode, got %v", *res.SampleID)
	}
	if res.FrontendLabel != "wasm" || res.Report.GotoCount != 0 || !res.Report.Equivalence.Passed {
		t.Fatalf("unexpected custom wasm decompile result: %+v", res)
	}
	if !res.Report.SSAVerifiedBefore || !res.Report.SSAVerifiedAfter {
		t.Fatalf("expected SSA verified before and after")
	}
	if !strings.Contains(res.Report.PseudoRust, "add_pair") || !strings.Contains(res.Report.PseudoC, "add_pair") {
		t.Fatalf("expected exported function name add_pair in Pseudo-Rust/C:\nRust:\n%s\nC:\n%s",
			res.Report.PseudoRust, res.Report.PseudoC)
	}

	// Verify invalid custom hex fails with structured 400 APIError.
	_, err = cli.DecompileCustom(ctx, "wasm", "deadbeef")
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 APIError for invalid wasm magic, got %v", err)
	}
}

func TestE2ELiveRustSSEStreamAndVaultVerify(t *testing.T) {
	managed := startLiveEngine(t)
	cli := managed.Client()

	streamCtx, streamCancel := context.WithCancel(context.Background())
	defer streamCancel()

	msgCh, errCh := cli.StreamEvents(streamCtx)

	// Wait for immediate vault connected event.
	select {
	case msg, ok := <-msgCh:
		if !ok {
			t.Fatal("SSE stream closed before initial event")
		}
		if msg.Event != "vault" || msg.Parsed == nil {
			t.Fatalf("expected initial vault SSE event, got %+v", msg)
		}
	case err := <-errCh:
		t.Fatalf("SSE stream error: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial SSE vault event")
	}

	// Trigger a live decompilation and verify an SSE event arrives.
	opCtx, opCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer opCancel()
	if _, err := cli.DecompileSample(opCtx, "wasm_fibonacci_loop"); err != nil {
		t.Fatalf("DecompileSample failed: %v", err)
	}

	sawDecompile := false
	deadline := time.After(5 * time.Second)
	for !sawDecompile {
		select {
		case msg, ok := <-msgCh:
			if !ok {
				t.Fatal("SSE stream closed unexpectedly")
			}
			if msg.Event == "decompile" && msg.Parsed != nil && msg.Parsed.SubjectID == "wasm_fibonacci_loop" {
				sawDecompile = true
			}
		case err := <-errCh:
			if err != nil {
				t.Fatalf("SSE error while waiting for decompile event: %v", err)
			}
		case <-deadline:
			t.Fatal("timed out waiting for decompile SSE event")
		}
	}

	streamCancel()

	// Independent vault verification must show >= 1 sealed leaf and pass every proof.
	vault, err := cli.VerifyVault(opCtx)
	if err != nil {
		t.Fatalf("VerifyVault failed: %v", err)
	}
	if !vault.Valid || vault.TreeSize < 1 || !vault.SignatureValid || !vault.AllInclusionProofsValid {
		t.Fatalf("unexpected vault verification: %+v", vault)
	}
}

func TestE2ELiveWebStudioHTTPProxyAndReports(t *testing.T) {
	managed := startLiveEngine(t)

	orch, err := orchestrator.New(managed.Client())
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	studio, err := webui.NewServer(orch)
	if err != nil {
		t.Fatalf("webui.NewServer: %v", err)
	}
	ts := httptest.NewServer(studio.Handler())
	defer ts.Close()

	// 1. Static Studio assets + strict security headers
	for _, asset := range []string{"/", "/app.css", "/app.js"} {
		resp, err := http.Get(ts.URL + asset)
		if err != nil {
			t.Fatalf("GET %s failed: %v", asset, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("GET %s status=%d len=%d", asset, resp.StatusCode, len(body))
		}
		if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security headers on %s", asset)
		}
	}

	// 2. Proxy POST /api/v1/showcase through Go studio to live Rust hyperion-core
	showResp, err := http.Post(ts.URL+"/api/v1/showcase", "application/json", bytes.NewBufferString(`{"seed":2026,"budget":4000}`))
	if err != nil {
		t.Fatalf("POST /api/v1/showcase through proxy: %v", err)
	}
	showBody, _ := io.ReadAll(showResp.Body)
	_ = showResp.Body.Close()
	if showResp.StatusCode != http.StatusOK {
		t.Fatalf("proxied showcase status=%d body=%s", showResp.StatusCode, string(showBody))
	}

	// 3. Control status reports healthy Rust core + populated cached_showcase
	stResp, err := http.Get(ts.URL + "/api/v1/control/status")
	if err != nil {
		t.Fatalf("GET /api/v1/control/status: %v", err)
	}
	var st webui.ControlStatus
	if err := json.NewDecoder(stResp.Body).Decode(&st); err != nil {
		_ = stResp.Body.Close()
		t.Fatalf("decode control status: %v", err)
	}
	_ = stResp.Body.Close()
	if !st.EngineHealthy || st.Author != client.AuthorAttribution || st.CachedShowcase == nil || !st.CachedShowcase.HasShowcase || st.CachedShowcase.SamplesDecompiled != 5 {
		t.Fatalf("unexpected live control status: %+v", st)
	}

	// 4. Downloadable HTML, Markdown, and JSON executive reports
	for _, fmtName := range []string{"html", "md", "json"} {
		rResp, err := http.Get(ts.URL + "/api/v1/control/report?format=" + fmtName)
		if err != nil {
			t.Fatalf("GET control/report?format=%s: %v", fmtName, err)
		}
		raw, _ := io.ReadAll(rResp.Body)
		_ = rResp.Body.Close()
		if rResp.StatusCode != http.StatusOK || !strings.Contains(string(raw), client.AuthorAttribution) {
			t.Fatalf("report format=%s status=%d len=%d", fmtName, rResp.StatusCode, len(raw))
		}
	}

	// 5. Unbuffered SSE proxy forwarding live Rust events
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/stream", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /api/v1/stream via proxy: %v", err)
	}
	defer sseResp.Body.Close()
	scanner := bufio.NewScanner(sseResp.Body)
	gotEvent := false
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "data:") {
			gotEvent = true
			break
		}
	}
	sseCancel()
	if !gotEvent {
		t.Fatal("proxied SSE stream yielded no data frame")
	}
}

func TestE2ELiveCLIShowcaseAndReportArtifacts(t *testing.T) {
	bin := requireLiveRustBinary(t)
	tmpDir := t.TempDir()
	htmlPath := filepath.Join(tmpDir, "executive.html")
	mdPath := filepath.Join(tmpDir, "executive.md")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{
		"showcase",
		"--engine-bin", bin,
		"--seed", "2026",
		"--budget", "4000",
		"--stress",
		"--stress-workers", "4",
		"--stress-requests", "5",
		"--report-html", htmlPath,
		"--report-md", mdPath,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("live CLI showcase failed (exit %d): stderr=%s", code, stderr.String())
	}

	outStr := stdout.String()
	for _, want := range []string{
		client.AuthorAttribution,
		"framed-protocol",
		"differential-codec",
		"expr-grammar",
		"concolic-gate",
		"wasm_mba_checksum",
		"regbc_obfuscated_auth",
		"stackbc_switch_dispatcher",
		"wasm_fibonacci_loop",
		"regbc_nested_diamond",
		"VERIFIED (TAMPER-EVIDENT SEAL INTACT)",
	} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("live CLI showcase output missing %q", want)
		}
	}

	if raw, err := os.ReadFile(htmlPath); err != nil || !strings.Contains(string(raw), client.AuthorAttribution) {
		t.Fatalf("HTML report artifact invalid: err=%v len=%d", err, len(raw))
	}
	if raw, err := os.ReadFile(mdPath); err != nil || !strings.Contains(string(raw), "wasm_mba_checksum") {
		t.Fatalf("Markdown report artifact invalid: err=%v len=%d", err, len(raw))
	}
}
