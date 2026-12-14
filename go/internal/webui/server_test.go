package webui

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/limitless-mario/hyperion-forge/go/internal/client"
	"github.com/limitless-mario/hyperion-forge/go/internal/orchestrator"
)

func newMockCoreServer(t *testing.T) *httptest.Server {
	t.Helper()
	sid := "wasm_mba_checksum"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.HealthResponse{
			Status:           "ok",
			Service:          "hyperion-core",
			Version:          "0.1.0",
			Author:           client.AuthorAttribution,
			FuzzTargets:      4,
			DecompileSamples: 5,
			VaultTreeSize:    5,
			VaultRootHex:     strings.Repeat("a", 64),
		})
	})
	mux.HandleFunc("GET /api/v1/fuzz/targets", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.FuzzTargetsResponse{
			Targets: []client.FuzzTargetInfo{{ID: "framed-protocol", EstimatedEdges: 48}},
		})
	})
	mux.HandleFunc("POST /api/v1/showcase", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.ShowcaseReport{
			GeneratedAtUTC: "2026-12-13T17:35:00Z",
			Author:         client.AuthorAttribution,
			Seed:           2026,
			BudgetExecs:    4000,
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
				PeakExecsPerSec:   300000,
			},
			DecompileAll: client.DecompileAllResponse{
				TotalSamples:          5,
				AllVerifiedSSA:        true,
				AllGotoFree:           true,
				AllEquivalent:         true,
				AvgInstReductionPct:   74.5,
				TotalMBACollapsed:     18,
				TotalOpaqueEliminated: 3,
				Items: []client.DecompileItemResponse{
					{
						SampleID:         &sid,
						FrontendLabel:    "wasm",
						InstReductionPct: 84.9,
						Report: client.DecompileReport{
							GotoCount:   0,
							PseudoRust:  "fn checksum() -> i32 { 1 }",
							PseudoC:     "int32_t checksum(void) { return 1; }",
							Equivalence: client.SemanticEquivalenceReport{Passed: true, VectorsTested: 6},
						},
					},
				},
			},
			KPI: client.ShowcaseKpi{
				FrontierCoverageGainRatio: 7.95,
				FrontierTotalEdges:        159,
				BaselineTotalEdges:        20,
				FrontierFindings:          4,
				DecompiledSamples:         5,
				AllSemanticEquivalent:     true,
				VaultValid:                true,
				VaultTreeSize:             8,
			},
			VaultVerification: client.VaultVerificationReport{
				Valid:       true,
				TreeSize:    8,
				RootHashHex: strings.Repeat("a", 64),
			},
		})
	})
	mux.HandleFunc("GET /api/v1/vault/verify", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.VaultVerificationReport{
			Valid:                   true,
			TreeSize:                8,
			RootHashHex:             strings.Repeat("a", 64),
			PublicKeyHex:            strings.Repeat("b", 64),
			SignatureValid:          true,
			RootRecomputedMatch:     true,
			AllInclusionProofsValid: true,
			ConsistencyProofValid:   true,
			VerifiedLeaves:          8,
		})
	})
	mux.HandleFunc("POST /api/v1/reset", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.ResetResponse{Status: "reset"})
	})
	mux.HandleFunc("GET /api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprint(w, "event: vault\ndata: {\"event_type\":\"vault\",\"summary\":\"ready\",\"subject_id\":\"vault\",\"vault_tree_size\":0,\"vault_root_hex\":\"aaaa\"}\n\n")
		flusher.Flush()
		<-r.Context().Done()
	})
	return httptest.NewServer(mux)
}

func TestEmbeddedStaticAssetsAndSecurityHeaders(t *testing.T) {
	t.Parallel()

	coreSrv := newMockCoreServer(t)
	defer coreSrv.Close()

	cli, err := client.NewClient(coreSrv.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	orch, err := orchestrator.New(cli)
	if err != nil {
		t.Fatalf("orchestrator.New: %v", err)
	}
	webSrv, err := NewServer(orch)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	for _, path := range []string{"/", "/app.css", "/app.js"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, resp.StatusCode)
		}
		if len(body) == 0 {
			t.Fatalf("GET %s returned empty body", path)
		}
		if got := resp.Header.Get("Content-Security-Policy"); got != strictUICSP {
			t.Fatalf("GET %s CSP = %q, want %q", path, got, strictUICSP)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("GET %s X-Content-Type-Options = %q", path, got)
		}
		if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("GET %s X-Frame-Options = %q", path, got)
		}
	}
}

func TestControlStatusCachingReportsAndReset(t *testing.T) {
	t.Parallel()

	coreSrv := newMockCoreServer(t)
	defer coreSrv.Close()

	cli, _ := client.NewClient(coreSrv.URL)
	orch, _ := orchestrator.New(cli)
	webSrv, err := NewServer(orch)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// Cold status check before any showcase.
	resp, err := http.Get(ts.URL + "/api/v1/control/status")
	if err != nil {
		t.Fatalf("GET control/status: %v", err)
	}
	var st ControlStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode control/status: %v", err)
	}
	_ = resp.Body.Close()
	if !st.EngineHealthy || st.Author != client.AuthorAttribution || st.CachedShowcase != nil {
		t.Fatalf("unexpected cold control/status: %+v", st)
	}

	// Proxy POST /api/v1/showcase should populate cache automatically.
	showResp, err := http.Post(ts.URL+"/api/v1/showcase", "application/json", bytes.NewBufferString(`{"seed":2026,"budget":4000}`))
	if err != nil {
		t.Fatalf("POST showcase: %v", err)
	}
	_ = showResp.Body.Close()
	if showResp.StatusCode != http.StatusOK {
		t.Fatalf("POST showcase status = %d", showResp.StatusCode)
	}

	// Status should now include cached_showcase summary.
	resp, _ = http.Get(ts.URL + "/api/v1/control/status")
	var stAfter ControlStatus
	_ = json.NewDecoder(resp.Body).Decode(&stAfter)
	_ = resp.Body.Close()
	if stAfter.CachedShowcase == nil || !stAfter.CachedShowcase.HasShowcase || stAfter.CachedShowcase.TotalFrontierEdges != 159 {
		t.Fatalf("expected populated cached_showcase, got %+v", stAfter.CachedShowcase)
	}

	// Export HTML, Markdown, and JSON reports.
	for _, tc := range []struct {
		format      string
		contentType string
		contains    string
	}{
		{"html", "text/html", client.AuthorAttribution},
		{"md", "text/markdown", "# HYPERION-FORGE Executive Verification Report"},
		{"json", "application/json", `"control_plane": "hyperion-ctl"`},
	} {
		repResp, err := http.Get(ts.URL + "/api/v1/control/report?format=" + tc.format)
		if err != nil {
			t.Fatalf("GET report %s: %v", tc.format, err)
		}
		raw, _ := io.ReadAll(repResp.Body)
		_ = repResp.Body.Close()
		if repResp.StatusCode != http.StatusOK {
			t.Fatalf("GET report %s status = %d", tc.format, repResp.StatusCode)
		}
		if !strings.Contains(repResp.Header.Get("Content-Type"), tc.contentType) {
			t.Fatalf("report %s Content-Type = %q", tc.format, repResp.Header.Get("Content-Type"))
		}
		if !strings.Contains(string(raw), tc.contains) {
			t.Fatalf("report %s missing %q", tc.format, tc.contains)
		}
	}

	// Invalid format returns 400.
	badResp, _ := http.Get(ts.URL + "/api/v1/control/report?format=pdf")
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad format, got %d", badResp.StatusCode)
	}

	// Reset clears cached showcase.
	rstResp, _ := http.Post(ts.URL+"/api/v1/reset", "application/json", bytes.NewBufferString(`{}`))
	_ = rstResp.Body.Close()
	if orch.CachedSummary() != nil {
		t.Fatal("expected cache cleared after POST /api/v1/reset")
	}
}

func TestUnbufferedSSEProxyStreaming(t *testing.T) {
	t.Parallel()

	coreSrv := newMockCoreServer(t)
	defer coreSrv.Close()

	cli, _ := client.NewClient(coreSrv.URL)
	orch, _ := orchestrator.New(cli)
	webSrv, _ := NewServer(orch)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/stream: %v", err)
	}
	defer resp.Body.Close()

	if !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE Content-Type: %q", resp.Header.Get("Content-Type"))
	}

	scanner := bufio.NewScanner(resp.Body)
	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		lines = append(lines, line)
		if strings.HasPrefix(line, "data:") {
			break
		}
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "event: vault") || !strings.Contains(joined, `"summary":"ready"`) {
		t.Fatalf("SSE proxy did not forward immediate frame: %q", joined)
	}
	cancel()
}

func TestControlReportColdStartAutoShowcaseAndDownload(t *testing.T) {
	t.Parallel()

	coreSrv := newMockCoreServer(t)
	defer coreSrv.Close()

	cli, _ := client.NewClient(coreSrv.URL)
	orch, _ := orchestrator.New(cli)
	webSrv, _ := NewServer(orch)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/api/v1/control/report?format=html&download=1")
	if err != nil {
		t.Fatalf("GET cold report: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cold report status = %d", resp.StatusCode)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("expected attachment disposition, got %q", resp.Header.Get("Content-Disposition"))
	}
	if got := resp.Header.Get("Content-Security-Policy"); got != standaloneHTMLCSP {
		t.Fatalf("unexpected standalone HTML CSP: %q", got)
	}
	if !strings.Contains(string(body), client.AuthorAttribution) {
		t.Fatal("cold auto-generated HTML report missing author attribution")
	}
}

func TestNewServerValidationAndMethodGuards(t *testing.T) {
	t.Parallel()

	if _, err := NewServer(nil); err == nil {
		t.Fatal("expected error for nil orchestrator")
	}

	coreSrv := newMockCoreServer(t)
	defer coreSrv.Close()

	cli, _ := client.NewClient(coreSrv.URL)
	orch, _ := orchestrator.New(cli)
	webSrv, _ := NewServer(orch)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// POST to static root rejected with 405.
	resp, err := http.Post(ts.URL+"/", "text/plain", strings.NewReader("nope"))
	if err != nil {
		t.Fatalf("POST /: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST / status = %d, want 405", resp.StatusCode)
	}

	// Transparent reverse proxy to /api/v1/fuzz/targets works.
	tResp, err := http.Get(ts.URL + "/api/v1/fuzz/targets")
	if err != nil {
		t.Fatalf("GET /api/v1/fuzz/targets: %v", err)
	}
	var targets client.FuzzTargetsResponse
	if err := json.NewDecoder(tResp.Body).Decode(&targets); err != nil {
		_ = tResp.Body.Close()
		t.Fatalf("decode proxied targets: %v", err)
	}
	_ = tResp.Body.Close()
	if len(targets.Targets) != 1 || targets.Targets[0].ID != "framed-protocol" {
		t.Fatalf("unexpected proxied targets: %+v", targets)
	}
}
