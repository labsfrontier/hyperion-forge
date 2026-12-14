package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/limitless-mario/hyperion-forge/go/internal/client"
)

func TestNewOrchestratorRejectsNilClient(t *testing.T) {
	t.Parallel()
	if _, err := New(nil); err == nil {
		t.Fatal("expected error when client is nil")
	}
}

func TestRunFullShowcaseAndVaultVerification(t *testing.T) {
	t.Parallel()

	var vaultVerifyCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{
				Status:           "ok",
				Service:          "hyperion-core",
				Author:           client.AuthorAttribution,
				FuzzTargets:      4,
				DecompileSamples: 5,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/showcase":
			sid := "wasm_mba_checksum"
			_ = json.NewEncoder(w).Encode(client.ShowcaseReport{
				GeneratedAtUTC: "2026-12-13T17:20:00Z",
				Author:         client.AuthorAttribution,
				Seed:           2026,
				BudgetExecs:    4000,
				DurationMs:     120,
				FuzzCompare: client.FuzzCompareResponse{
					Benchmark: client.ComparativeBenchmarkReport{
						Seed:                   2026,
						BudgetExecs:            4000,
						TotalBaselineEdges:     20,
						TotalFrontierEdges:     159,
						TotalBaselineFindings:  0,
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
							Title:            "WASM MBA Checksum",
							FrontendLabel:    "wasm",
							InstReductionPct: 84.9,
							Report: client.DecompileReport{
								GotoCount:   0,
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
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/vault/verify":
			vaultVerifyCalls.Add(1)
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
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli, err := client.NewClient(srv.URL)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	orch, err := New(cli)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	bundle, err := orch.RunFullShowcase(context.Background(), 2026, 4000)
	if err != nil {
		t.Fatalf("RunFullShowcase: %v", err)
	}
	if vaultVerifyCalls.Load() != 1 {
		t.Fatalf("expected 1 independent VerifyVault call, got %d", vaultVerifyCalls.Load())
	}
	if bundle.Author != client.AuthorAttribution || bundle.Showcase == nil || bundle.VaultCheck == nil || !bundle.VaultCheck.Valid {
		t.Fatalf("unexpected ForgeBundle: %+v", bundle)
	}

	summary := orch.CachedSummary()
	if summary == nil || !summary.HasShowcase || summary.TotalFrontierEdges != 159 || !summary.VaultValid {
		t.Fatalf("unexpected CachedSummary: %+v", summary)
	}

	orch.ClearCache()
	if orch.CachedSummary() != nil || orch.CachedBundle() != nil {
		t.Fatal("expected cache to be empty after ClearCache")
	}
}

func TestRunFullShowcaseFailsOnInvalidVault(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/health":
			_ = json.NewEncoder(w).Encode(client.HealthResponse{Status: "ok"})
		case "/api/v1/showcase":
			_ = json.NewEncoder(w).Encode(client.ShowcaseReport{Author: client.AuthorAttribution})
		case "/api/v1/vault/verify":
			_ = json.NewEncoder(w).Encode(client.VaultVerificationReport{
				Valid:  false,
				Errors: []string{"tampered root hash"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli, _ := client.NewClient(srv.URL)
	orch, _ := New(cli)
	if _, err := orch.RunFullShowcase(context.Background(), 2026, 4000); err == nil {
		t.Fatal("expected error when independent vault check fails")
	}
}

func TestRunDecompileStressConcurrencyAndMetrics(t *testing.T) {
	t.Parallel()

	var totalCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/decompile/sample" {
			http.NotFound(w, r)
			return
		}
		var req client.DecompileSampleRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		totalCalls.Add(1)
		id := req.SampleID
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.DecompileItemResponse{
			SampleID:         &id,
			FrontendLabel:    "wasm",
			InstReductionPct: 80.0,
			Report: client.DecompileReport{
				SSAVerifiedBefore: true,
				SSAVerifiedAfter:  true,
				GotoCount:         0,
				Equivalence: client.SemanticEquivalenceReport{
					Passed:        true,
					VectorsTested: 5,
				},
			},
		})
	}))
	defer srv.Close()

	cli, _ := client.NewClient(srv.URL)
	orch, _ := New(cli)

	stress, err := orch.RunDecompileStress(context.Background(), 6, 5)
	if err != nil {
		t.Fatalf("RunDecompileStress: %v", err)
	}
	if totalCalls.Load() != 30 {
		t.Fatalf("expected 30 concurrent calls, got %d", totalCalls.Load())
	}
	if stress.SucceededRequests != 30 || stress.FailedRequests != 0 {
		t.Fatalf("unexpected success/fail counts: %+v", stress)
	}
	if !stress.AllEquivalent || !stress.AllZeroGoto || stress.EquivalencePassRatePct != 100 || stress.ZeroGotoRatePct != 100 {
		t.Fatalf("expected 100%% equivalence and zero goto: %+v", stress)
	}
	if stress.DecompilationsPerSec <= 0 || stress.P99LatencyMs < stress.P50LatencyMs {
		t.Fatalf("unexpected throughput/percentile metrics: %+v", stress)
	}
	if len(stress.SampleCounts) != len(StressSampleIDs) {
		t.Fatalf("expected all 5 showcase samples exercised, got %v", stress.SampleCounts)
	}
}

func TestPercentileMathEdgeCases(t *testing.T) {
	t.Parallel()

	if got := percentile(nil, 0.95); got != 0 {
		t.Fatalf("empty percentile = %v, want 0", got)
	}
	if got := percentile([]float64{4.2}, 0.99); got != 4.2 {
		t.Fatalf("singleton percentile = %v, want 4.2", got)
	}
	vals := []float64{1, 2, 3, 4, 5}
	if got := percentile(vals, 0.50); got != 3 {
		t.Fatalf("p50 = %v, want 3", got)
	}
	if got := percentile(vals, 0.99); got < 4.9 || got > 5.0 {
		t.Fatalf("p99 = %v, want ~4.96", got)
	}
}

func TestOrchestratorPartialCacheSummaries(t *testing.T) {
	t.Parallel()

	cli, err := client.NewClient("http://127.0.0.1:9999")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	orch, err := New(cli)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if orch.CachedSummary() != nil {
		t.Fatal("expected nil CachedSummary on fresh orchestrator")
	}

	orch.RecordCompare(&client.FuzzCompareResponse{
		Benchmark: client.ComparativeBenchmarkReport{
			Seed:                   2026,
			BudgetExecs:            4000,
			TotalBaselineEdges:     20,
			TotalFrontierEdges:     155,
			TotalFrontierFindings:  4,
			FrontierWinsAllTargets: true,
		},
		VaultReceipt: client.VaultEntryReceipt{TreeSize: 2, RootHashHex: "abcd"},
	})
	sum := orch.CachedSummary()
	if sum == nil || !sum.HasCompare || sum.HasDecompile || sum.TotalFrontierEdges != 155 {
		t.Fatalf("unexpected compare-only summary: %+v", sum)
	}

	sid := "wasm_mba_checksum"
	orch.RecordDecompileItem(&client.DecompileItemResponse{
		SampleID:         &sid,
		InstReductionPct: 84.9,
		Report: client.DecompileReport{
			GotoCount:   0,
			Metrics:     client.OptMetrics{MBAPatternsCollapsed: 3, OpaquePredicatesEliminated: 1},
			Equivalence: client.SemanticEquivalenceReport{Passed: true, VectorsTested: 6},
		},
		VaultReceipt: client.VaultEntryReceipt{TreeSize: 3, RootHashHex: "ef01"},
	})
	sum = orch.CachedSummary()
	if sum == nil || !sum.HasCompare || !sum.HasDecompile || sum.SamplesDecompiled != 1 || sum.TotalMBACollapsed != 3 {
		t.Fatalf("unexpected compare+item summary: %+v", sum)
	}

	orch.RecordDecompileAll(&client.DecompileAllResponse{
		TotalSamples:          5,
		AllEquivalent:         true,
		AllGotoFree:           true,
		AvgInstReductionPct:   74.5,
		TotalMBACollapsed:     18,
		TotalOpaqueEliminated: 3,
		VaultReceipt:          client.VaultEntryReceipt{TreeSize: 9, RootHashHex: "9999"},
	})
	sum = orch.CachedSummary()
	if sum == nil || sum.SamplesDecompiled != 5 || sum.TotalMBACollapsed != 18 || sum.VaultLeafCount != 9 {
		t.Fatalf("unexpected decompile-all summary: %+v", sum)
	}
}
