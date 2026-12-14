package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

func startMockEngineForCLI(t *testing.T, vaultValid bool) *httptest.Server {
	t.Helper()
	sid := "wasm_mba_checksum"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.HealthResponse{
			Status:           "ok",
			Service:          "hyperion-core",
			Author:           client.AuthorAttribution,
			FuzzTargets:      4,
			DecompileSamples: 5,
		})
	})
	mux.HandleFunc("POST /api/v1/showcase", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.ShowcaseReport{
			GeneratedAtUTC: "2026-12-13T17:40:00Z",
			Author:         client.AuthorAttribution,
			Seed:           2026,
			BudgetExecs:    4000,
			DurationMs:     50,
			FuzzCompare: client.FuzzCompareResponse{
				Benchmark: client.ComparativeBenchmarkReport{
					Seed:                   2026,
					BudgetExecs:            4000,
					TotalBaselineEdges:     20,
					TotalFrontierEdges:     159,
					TotalFrontierFindings:  4,
					FrontierWinsAllTargets: true,
				},
				CoverageGainRatio: 7.95,
				PeakExecsPerSec:   250000,
			},
			DecompileAll: client.DecompileAllResponse{
				TotalSamples:          1,
				AllVerifiedSSA:        true,
				AllGotoFree:           true,
				AllEquivalent:         true,
				AvgInstReductionPct:   84.9,
				TotalMBACollapsed:     3,
				TotalOpaqueEliminated: 1,
				Items: []client.DecompileItemResponse{
					{
						SampleID:         &sid,
						FrontendLabel:    "wasm",
						InstReductionPct: 84.9,
						Report: client.DecompileReport{
							SSAVerifiedBefore: true,
							SSAVerifiedAfter:  true,
							GotoCount:         0,
							PseudoRust:        "fn checksum(a: i32) -> i32 { a }",
							PseudoC:           "int32_t checksum(int32_t a) { return a; }",
							Equivalence:       client.SemanticEquivalenceReport{Passed: true, VectorsTested: 6},
						},
					},
				},
			},
			KPI: client.ShowcaseKpi{
				FrontierCoverageGainRatio: 7.95,
				FrontierTotalEdges:        159,
				BaselineTotalEdges:        20,
				FrontierFindings:          4,
				DecompiledSamples:         1,
				AllSemanticEquivalent:     true,
				VaultValid:                vaultValid,
				VaultTreeSize:             6,
			},
			VaultVerification: client.VaultVerificationReport{
				Valid:       vaultValid,
				TreeSize:    6,
				RootHashHex: strings.Repeat("a", 64),
			},
		})
	})
	mux.HandleFunc("POST /api/v1/decompile/sample", func(w http.ResponseWriter, r *http.Request) {
		var req client.DecompileSampleRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		id := req.SampleID
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.DecompileItemResponse{
			SampleID:         &id,
			FrontendLabel:    "wasm",
			InstReductionPct: 84.9,
			Report: client.DecompileReport{
				SSAVerifiedBefore: true,
				SSAVerifiedAfter:  true,
				GotoCount:         0,
				Equivalence:       client.SemanticEquivalenceReport{Passed: true, VectorsTested: 5},
			},
		})
	})
	mux.HandleFunc("GET /api/v1/vault/verify", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		errs := []string{}
		if !vaultValid {
			errs = []string{"signature mismatch"}
		}
		_ = json.NewEncoder(w).Encode(client.VaultVerificationReport{
			Valid:                   vaultValid,
			TreeSize:                6,
			RootHashHex:             strings.Repeat("a", 64),
			PublicKeyHex:            strings.Repeat("b", 64),
			SignatureValid:          vaultValid,
			RootRecomputedMatch:     vaultValid,
			AllInclusionProofsValid: vaultValid,
			ConsistencyProofValid:   vaultValid,
			VerifiedLeaves:          6,
			Errors:                  errs,
		})
	})
	return httptest.NewServer(mux)
}

func TestCLIVersionSubcommand(t *testing.T) {
	t.Parallel()

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{"version"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("version exit = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), client.AuthorAttribution) || !strings.Contains(out.String(), client.ControlPlaneName) {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	code = run(context.Background(), []string{"version", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("version --json exit = %d", code)
	}
	var payload map[string]string
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid version json: %v", err)
	}
	if payload["author"] != client.AuthorAttribution {
		t.Fatalf("unexpected author in JSON: %+v", payload)
	}
}

func TestCLIUnknownSubcommandAndHelp(t *testing.T) {
	t.Parallel()

	var out, errBuf bytes.Buffer
	if code := run(context.Background(), nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on empty args, got %d", code)
	}
	if code := run(context.Background(), []string{"bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unknown subcommand, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "showcase") {
		t.Fatalf("help failed: code=%d out=%q", code, out.String())
	}
}

func TestCLIShowcaseCommandASCIIJSONAndFiles(t *testing.T) {
	t.Parallel()

	srv := startMockEngineForCLI(t, true)
	defer srv.Close()

	tmpDir := t.TempDir()
	htmlPath := filepath.Join(tmpDir, "reports", "forge.html")
	mdPath := filepath.Join(tmpDir, "reports", "forge.md")

	var out, errBuf bytes.Buffer
	code := run(context.Background(), []string{
		"showcase",
		"--engine-url", srv.URL,
		"--seed", "2026",
		"--budget", "4000",
		"--stress",
		"--stress-workers", "4",
		"--stress-requests", "3",
		"--report-html", htmlPath,
		"--report-md", mdPath,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("showcase exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), client.AuthorAttribution) || !strings.Contains(out.String(), "CONCURRENT Go->Rust DECOMPILATION STRESS ENGINE") {
		t.Fatalf("unexpected ASCII output:\n%s", out.String())
	}

	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil || !strings.Contains(string(htmlBytes), client.AuthorAttribution) {
		t.Fatalf("HTML file invalid: err=%v len=%d", err, len(htmlBytes))
	}
	mdBytes, err := os.ReadFile(mdPath)
	if err != nil || !strings.Contains(string(mdBytes), "# HYPERION-FORGE Executive Verification Report") {
		t.Fatalf("Markdown file invalid: err=%v len=%d", err, len(mdBytes))
	}

	// JSON output mode
	out.Reset()
	errBuf.Reset()
	code = run(context.Background(), []string{"showcase", "--engine-url", srv.URL, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("showcase --json exit=%d stderr=%s", code, errBuf.String())
	}
	var bundle orchestrator.ForgeBundle
	if err := json.Unmarshal(out.Bytes(), &bundle); err != nil || bundle.Showcase == nil {
		t.Fatalf("invalid showcase JSON: err=%v", err)
	}
}

func TestCLIVerifySubcommandSuccessAndFailure(t *testing.T) {
	t.Parallel()

	okSrv := startMockEngineForCLI(t, true)
	defer okSrv.Close()

	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{"verify", "--engine-url", okSrv.URL}, &out, &errBuf); code != 0 {
		t.Fatalf("verify ok failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "VERIFIED") {
		t.Fatalf("unexpected verify stdout: %q", out.String())
	}

	badSrv := startMockEngineForCLI(t, false)
	defer badSrv.Close()
	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"verify", "--engine-url", badSrv.URL, "--json"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected verify exit 1 for tampered vault, got %d", code)
	}
}

func TestCLIServeSubcommandGracefulShutdown(t *testing.T) {
	t.Parallel()

	srv := startMockEngineForCLI(t, true)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	var stdoutBuf bytes.Buffer
	exitCh := make(chan int, 1)

	go func() {
		code := run(ctx, []string{"serve", "--bind", "127.0.0.1:0", "--engine-url", srv.URL}, &stdoutBuf, pw)
		_ = pw.Close()
		exitCh <- code
	}()

	var studioURL string
	scanner := bufio.NewScanner(pr)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, studioListenPrefix) {
			studioURL = strings.TrimSpace(strings.TrimPrefix(line, studioListenPrefix))
			break
		}
	}
	go func() {
		_, _ = io.Copy(io.Discard, pr)
	}()

	if studioURL == "" {
		cancel()
		t.Fatal("serve did not emit HYPERION_STUDIO_LISTEN=<url>")
	}

	resp, err := http.Get(studioURL + "/api/v1/control/status")
	if err != nil {
		cancel()
		t.Fatalf("GET control/status on served studio: %v", err)
	}
	var st webui.ControlStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("decode status: %v", err)
	}
	_ = resp.Body.Close()
	if !st.EngineHealthy || st.Author != client.AuthorAttribution {
		cancel()
		t.Fatalf("unexpected status: %+v", st)
	}

	cancel()
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("expected clean exit 0 on ctx cancel, got %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down within 5s")
	}
}
