package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewClientValidation(t *testing.T) {
	t.Parallel()

	badURLs := []string{"", "   ", "ftp://127.0.0.1:8080", "http://", "://broken"}
	for _, raw := range badURLs {
		if _, err := NewClient(raw); err == nil {
			t.Fatalf("expected error for invalid URL %q, got nil", raw)
		}
	}

	cli, err := NewClient("http://127.0.0.1:8999/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cli.BaseURL() != "http://127.0.0.1:8999" {
		t.Fatalf("expected trimmed BaseURL, got %q", cli.BaseURL())
	}
}

func TestClientAllRESTEndpoints(t *testing.T) {
	t.Parallel()

	sampleID := "wasm_mba_checksum"
	mode := "frontier_hybrid"
	seed := uint64(2026)
	budget := 4000
	idom0 := uint32(0)
	val42 := int64(42)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, HealthResponse{
			Status:            "ok",
			Service:           "hyperion-core",
			Version:           "0.1.0",
			Author:            AuthorAttribution,
			FuzzTargets:       4,
			DecompileSamples:  5,
			VaultTreeSize:     3,
			VaultRootHex:      strings.Repeat("a", 64),
			VaultPublicKeyHex: strings.Repeat("b", 64),
			UptimeMs:          123,
		})
	})

	mux.HandleFunc("GET /api/v1/fuzz/targets", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, FuzzTargetsResponse{
			Targets: []FuzzTargetInfo{
				{ID: "framed-protocol", Description: "TLV + CRC32", EstimatedEdges: 48, InitialSeedCount: 1, DictionaryTokens: 4},
			},
		})
	})

	mux.HandleFunc("POST /api/v1/fuzz/campaign", func(w http.ResponseWriter, r *http.Request) {
		var req FuzzCampaignRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.TargetID == "unknown" {
			w.WriteHeader(http.StatusNotFound)
			writeTestJSON(w, APIErrorBody{Error: "unknown_target", Message: "unknown target"})
			return
		}
		writeTestJSON(w, FuzzCampaignResponse{
			Report: CampaignReport{
				TargetID:           req.TargetID,
				Mode:               "FrontierHybrid",
				Executions:         4000,
				DurationMs:         18,
				ExecsPerSec:        222222.2,
				UniqueEdges:        46,
				TotalPossibleEdges: 48,
				CoveragePct:        95.8,
				UniqueFindings:     1,
				MinimizedReproducers: []MinimizedReproducer{
					{
						Signature:            FindingSignature{TargetID: req.TargetID, InvariantID: "INV-01", Summary: "state mismatch"},
						MinimizedLen:         12,
						OriginalLen:          64,
						ReductionPct:         81.25,
						MinimizedHex:         "48595052",
						MinimizedUTF8Preview: "HYPR",
						MinimizedBytes:       []int{72, 89, 80, 82},
						InputBlake3:          strings.Repeat("c", 64),
					},
				},
			},
			VaultReceipt: VaultEntryReceipt{LeafIndex: 0, Kind: "fuzz_campaign", SubjectID: req.TargetID, TreeSize: 1},
		})
	})

	mux.HandleFunc("POST /api/v1/fuzz/compare", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, FuzzCompareResponse{
			Benchmark: ComparativeBenchmarkReport{
				Seed:                   seed,
				BudgetExecs:            budget,
				TotalBaselineEdges:     20,
				TotalFrontierEdges:     159,
				TotalBaselineFindings:  0,
				TotalFrontierFindings:  4,
				FrontierWinsAllTargets: true,
			},
			CoverageGainRatio: 7.95,
			PeakExecsPerSec:   310000.0,
			VaultReceipt:      VaultEntryReceipt{LeafIndex: 1, Kind: "fuzz_compare", TreeSize: 2},
		})
	})

	mux.HandleFunc("GET /api/v1/decompile/samples", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, DecompileSamplesResponse{
			Samples: []DecompileSampleInfo{
				{ID: sampleID, Title: "WASM MBA Checksum", Frontend: "wasm", BytecodeLen: 96, BytecodeHex: "0061736d01000000", TestVectorCount: 6},
			},
		})
	})

	makeDecompileItem := func(id *string) DecompileItemResponse {
		return DecompileItemResponse{
			SampleID:         id,
			Title:            "WASM MBA Checksum",
			Description:      "MBA + opaque predicate",
			FrontendLabel:    "wasm",
			InstReductionPct: 84.9,
			Report: DecompileReport{
				Frontend:          "Wasm",
				FunctionName:      "checksum",
				BytecodeLen:       96,
				SSAVerifiedBefore: true,
				SSAVerifiedAfter:  true,
				Metrics: OptMetrics{
					InstsBefore:                53,
					InstsAfter:                 8,
					BlocksBefore:               7,
					BlocksAfter:                4,
					MBAPatternsCollapsed:       3,
					OpaquePredicatesEliminated: 1,
					DeadInstsRemoved:           38,
				},
				InferredTypes: map[string]string{"v0": "I32"},
				CFGBefore:     CfgGraphSnapshot{Entry: 0, Nodes: []CfgNode{{ID: 0, Label: "bb0", IDom: &idom0}}},
				CFGAfter:      CfgGraphSnapshot{Entry: 0, Nodes: []CfgNode{{ID: 0, Label: "bb0"}}},
				GotoCount:     0,
				PseudoRust:    "fn checksum(arg0: i32) -> i32 { return arg0; }",
				PseudoC:       "int32_t checksum(int32_t arg0) { return arg0; }",
				Equivalence: SemanticEquivalenceReport{
					Passed:        true,
					VectorsTested: 1,
					Cases:         []EquivalenceCase{{Inputs: []int64{42}, Before: &val42, After: &val42, Matched: true}},
				},
			},
			VaultReceipt: VaultEntryReceipt{LeafIndex: 2, Kind: "decompile", TreeSize: 3},
		}
	}

	mux.HandleFunc("POST /api/v1/decompile/sample", func(w http.ResponseWriter, r *http.Request) {
		var req DecompileSampleRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		id := req.SampleID
		writeTestJSON(w, makeDecompileItem(&id))
	})

	mux.HandleFunc("POST /api/v1/decompile/all", func(w http.ResponseWriter, _ *http.Request) {
		id := sampleID
		writeTestJSON(w, DecompileAllResponse{
			TotalSamples:          1,
			AllVerifiedSSA:        true,
			AllGotoFree:           true,
			AllEquivalent:         true,
			AvgInstReductionPct:   84.9,
			TotalMBACollapsed:     3,
			TotalOpaqueEliminated: 1,
			TotalDeadInstsRemoved: 38,
			Items:                 []DecompileItemResponse{makeDecompileItem(&id)},
			VaultReceipt:          VaultEntryReceipt{LeafIndex: 3, Kind: "decompile_all", TreeSize: 4},
		})
	})

	mux.HandleFunc("POST /api/v1/decompile/custom", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, makeDecompileItem(nil))
	})

	mux.HandleFunc("POST /api/v1/showcase", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, ShowcaseReport{
			GeneratedAtUTC: "2026-12-13T17:20:00Z",
			Author:         AuthorAttribution,
			Seed:           seed,
			BudgetExecs:    budget,
			DurationMs:     140,
			KPI: ShowcaseKpi{
				FrontierCoverageGainRatio: 7.95,
				FrontierTotalEdges:        159,
				BaselineTotalEdges:        20,
				FrontierFindings:          4,
				DecompiledSamples:         5,
				TotalGotoCount:            0,
				AllSemanticEquivalent:     true,
				VaultValid:                true,
				VaultTreeSize:             10,
			},
			VaultVerification: VaultVerificationReport{Valid: true, TreeSize: 10},
		})
	})

	mux.HandleFunc("GET /api/v1/vault/verify", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, VaultVerificationReport{
			Valid:                   true,
			TreeSize:                10,
			RootHashHex:             strings.Repeat("d", 64),
			PublicKeyHex:            strings.Repeat("e", 64),
			SignatureValid:          true,
			RootRecomputedMatch:     true,
			AllInclusionProofsValid: true,
			ConsistencyProofValid:   true,
			VerifiedLeaves:          10,
		})
	})

	mux.HandleFunc("POST /api/v1/reset", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, ResetResponse{
			Status:            "reset",
			VaultTreeSize:     0,
			VaultRootHex:      strings.Repeat("0", 64),
			VaultPublicKeyHex: strings.Repeat("e", 64),
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	ctx := context.Background()

	health, err := cli.Health(ctx)
	if err != nil || health.Status != "ok" || health.Author != AuthorAttribution {
		t.Fatalf("Health mismatch: %+v err=%v", health, err)
	}

	targets, err := cli.FuzzTargets(ctx)
	if err != nil || len(targets.Targets) != 1 || targets.Targets[0].ID != "framed-protocol" {
		t.Fatalf("FuzzTargets mismatch: %+v err=%v", targets, err)
	}

	camp, err := cli.RunFuzzCampaign(ctx, FuzzCampaignRequest{TargetID: "framed-protocol", Mode: &mode, Seed: &seed, Budget: &budget})
	if err != nil || camp.Report.UniqueEdges != 46 || len(camp.Report.MinimizedReproducers[0].MinimizedBytes) != 4 {
		t.Fatalf("RunFuzzCampaign mismatch: %+v err=%v", camp, err)
	}

	_, err = cli.RunFuzzCampaign(ctx, FuzzCampaignRequest{TargetID: "unknown"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound || apiErr.Code != "unknown_target" {
		t.Fatalf("expected structured 404 APIError, got %v", err)
	}

	cmp, err := cli.CompareFuzzers(ctx, FuzzCompareRequest{Seed: &seed, Budget: &budget})
	if err != nil || !cmp.Benchmark.FrontierWinsAllTargets {
		t.Fatalf("CompareFuzzers mismatch: %+v err=%v", cmp, err)
	}

	samples, err := cli.DecompileSamples(ctx)
	if err != nil || len(samples.Samples) != 1 {
		t.Fatalf("DecompileSamples mismatch: %+v err=%v", samples, err)
	}

	item, err := cli.DecompileSample(ctx, sampleID)
	if err != nil || item.Report.GotoCount != 0 || !item.Report.Equivalence.Passed {
		t.Fatalf("DecompileSample mismatch: %+v err=%v", item, err)
	}

	allDec, err := cli.DecompileAll(ctx)
	if err != nil || !allDec.AllGotoFree || !allDec.AllEquivalent {
		t.Fatalf("DecompileAll mismatch: %+v err=%v", allDec, err)
	}

	custom, err := cli.DecompileCustom(ctx, "wasm", "0061736d01000000")
	if err != nil || custom.SampleID != nil {
		t.Fatalf("DecompileCustom mismatch: %+v err=%v", custom, err)
	}

	show, err := cli.RunShowcase(ctx, ShowcaseRequest{Seed: &seed, Budget: &budget})
	if err != nil || show.Author != AuthorAttribution || !show.KPI.VaultValid {
		t.Fatalf("RunShowcase mismatch: %+v err=%v", show, err)
	}

	vault, err := cli.VerifyVault(ctx)
	if err != nil || !vault.Valid || vault.VerifiedLeaves != 10 {
		t.Fatalf("VerifyVault mismatch: %+v err=%v", vault, err)
	}

	reset, err := cli.Reset(ctx)
	if err != nil || reset.Status != "reset" || reset.VaultTreeSize != 0 {
		t.Fatalf("Reset mismatch: %+v err=%v", reset, err)
	}
}

func TestClientStreamEventsAndCancellation(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprint(w, ": heartbeat\n\n")
		_, _ = fmt.Fprint(w, "event: vault\ndata: {\"event_type\":\"vault\",\"timestamp_utc\":\"2026-12-13T17:20:00Z\",\"summary\":\"connected\",\"subject_id\":\"vault\",\"vault_tree_size\":0,\"vault_root_hex\":\"abcd\"}\n\n")
		flusher.Flush()
		_, _ = fmt.Fprint(w, "event: decompile\ndata: {\"event_type\":\"decompile\",\"timestamp_utc\":\"2026-12-13T17:20:01Z\",\"summary\":\"wasm ok\",\"subject_id\":\"wasm_mba_checksum\",\"vault_tree_size\":1,\"vault_root_hex\":\"ef01\"}\n\n")
		flusher.Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()

	cli, err := NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	msgCh, errCh := cli.StreamEvents(ctx)

	var received []SSEMessage
	deadline := time.After(3 * time.Second)
	for len(received) < 2 {
		select {
		case msg, ok := <-msgCh:
			if !ok {
				t.Fatalf("stream closed prematurely after %d events", len(received))
			}
			received = append(received, msg)
		case err := <-errCh:
			if err != nil {
				t.Fatalf("unexpected SSE error: %v", err)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for 2 SSE events, got %d", len(received))
		}
	}

	if received[0].Event != "vault" || received[0].Parsed == nil || received[0].Parsed.SubjectID != "vault" {
		t.Fatalf("unexpected first SSE frame: %+v", received[0])
	}
	if received[1].Event != "decompile" || received[1].Parsed == nil || received[1].Parsed.VaultTreeSize != 1 {
		t.Fatalf("unexpected second SSE frame: %+v", received[1])
	}

	cancel()
	// Ensure channel closes cleanly on cancel (no goroutine leak).
	select {
	case _, ok := <-msgCh:
		if ok {
			// Drain any buffered frame, then wait for close.
			for range msgCh {
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SSE stream channel did not close after context cancel")
	}
}

func TestParseListenAnnouncementAndSupervisorLifecycle(t *testing.T) {
	t.Parallel()

	if addr, ok := parseListenAnnouncement("2026 INFO HYPERION_FORGE_LISTEN=127.0.0.1:41234"); !ok || addr != "127.0.0.1:41234" {
		t.Fatalf("parseListenAnnouncement failed: ok=%v addr=%q", ok, addr)
	}
	if _, ok := parseListenAnnouncement("unrelated stderr log"); ok {
		t.Fatal("expected unrelated line not to match")
	}

	// Spin up a mock HTTP health endpoint and a fake executable script announcing its address.
	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health" {
			http.NotFound(w, r)
			return
		}
		writeTestJSON(w, HealthResponse{Status: "ok", Service: "mock-core", Author: AuthorAttribution})
	}))
	defer healthSrv.Close()

	listenAddr := strings.TrimPrefix(healthSrv.URL, "http://")
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "fake-hyperion-core")
	script := fmt.Sprintf("#!/bin/sh\necho \"HYPERION_FORGE_LISTEN=%s\" >&2\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n", listenAddr)
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}

	discovered, err := DiscoverEngineBinary(fakeBin)
	if err != nil || discovered != fakeBin {
		t.Fatalf("DiscoverEngineBinary failed: path=%q err=%v", discovered, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	managed, err := StartManagedEngine(ctx, fakeBin)
	if err != nil {
		t.Fatalf("StartManagedEngine failed: %v", err)
	}
	if managed.BaseURL() != healthSrv.URL {
		t.Fatalf("unexpected BaseURL: got %q want %q", managed.BaseURL(), healthSrv.URL)
	}

	// Idempotent Stop must reap the process cleanly.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopCancel()
	if err := managed.Stop(stopCtx); err != nil {
		t.Fatalf("managed.Stop failed: %v", err)
	}
	if err := managed.Stop(stopCtx); err != nil {
		t.Fatalf("second managed.Stop failed: %v", err)
	}
}

func writeTestJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestClientInputValidationErrors(t *testing.T) {
	t.Parallel()

	cli, err := NewClient("http://127.0.0.1:9999")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()

	if _, err := cli.RunFuzzCampaign(ctx, FuzzCampaignRequest{TargetID: "   "}); err == nil {
		t.Fatal("expected error for blank target_id")
	}
	if _, err := cli.DecompileSample(ctx, ""); err == nil {
		t.Fatal("expected error for blank sample_id")
	}
	if _, err := cli.DecompileCustom(ctx, "", "0061736d"); err == nil {
		t.Fatal("expected error for blank frontend")
	}
	if _, err := cli.DecompileCustom(ctx, "wasm", "   "); err == nil {
		t.Fatal("expected error for blank bytecode_hex")
	}

	apiErr := &APIError{StatusCode: 400, Code: "invalid_request", Message: "bad hex"}
	if !strings.Contains(apiErr.Error(), "invalid_request") || !strings.Contains(apiErr.Error(), "bad hex") {
		t.Fatalf("unexpected APIError string: %q", apiErr.Error())
	}
}

func TestDiscoverEngineBinaryEnvAndFailure(t *testing.T) {
	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "hyperion-core")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}

	t.Setenv("HYPERION_CORE_BIN", fakeBin)
	got, err := DiscoverEngineBinary("")
	if err != nil || got != fakeBin {
		t.Fatalf("DiscoverEngineBinary via env = (%q, %v), want %q", got, err, fakeBin)
	}

	if _, err := DiscoverEngineBinary(filepath.Join(tmpDir, "nonexistent")); err == nil {
		t.Fatal("expected error for nonexistent explicit binary path")
	}
	if _, err := DiscoverEngineBinary(tmpDir); err == nil {
		t.Fatal("expected error when explicit binary path is a directory")
	}
}
