package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/limitless-mario/hyperion-forge/go/internal/client"
	"github.com/limitless-mario/hyperion-forge/go/internal/orchestrator"
)

func sampleBundle(xssProbe string) *orchestrator.ForgeBundle {
	sid := "wasm_mba_checksum"
	return &orchestrator.ForgeBundle{
		GeneratedAtRFC3339: "2026-12-13T17:30:00Z",
		Author:             client.AuthorAttribution,
		Platform:           client.PlatformName,
		ControlPlane:       client.ControlPlaneName,
		Version:            client.Version,
		GoVersion:          "go1.27.3",
		EngineURL:          "http://127.0.0.1:42000",
		Showcase: &client.ShowcaseReport{
			GeneratedAtUTC: "2026-12-13T17:30:00Z",
			Author:         client.AuthorAttribution,
			Seed:           2026,
			BudgetExecs:    4000,
			DurationMs:     115,
			FuzzCompare: client.FuzzCompareResponse{
				Benchmark: client.ComparativeBenchmarkReport{
					Seed:                   2026,
					BudgetExecs:            4000,
					TotalBaselineEdges:     20,
					TotalFrontierEdges:     159,
					TotalBaselineFindings:  0,
					TotalFrontierFindings:  4,
					FrontierWinsAllTargets: true,
					Comparisons: []client.TargetComparison{
						{
							TargetID: "framed-protocol",
							Baseline: client.CampaignReport{UniqueEdges: 3, CoveragePct: 6.2, UniqueFindings: 0},
							Frontier: client.CampaignReport{
								UniqueEdges:    46,
								CoveragePct:    95.8,
								UniqueFindings: 1,
								ExecsPerSec:    185000,
								I2SHits:        5,
								ConcolicSolves: 2,
								MinimizedReproducers: []client.MinimizedReproducer{
									{
										Signature: client.FindingSignature{
											TargetID:    "framed-protocol",
											InvariantID: "INV-CRC-STATE",
											Summary:     "state invariant " + xssProbe,
										},
										OriginalLen:  64,
										MinimizedLen: 14,
										ReductionPct: 78.1,
										MinimizedHex: "4859505201020304",
										InputBlake3:  strings.Repeat("a", 64),
									},
								},
							},
							EdgeGain:        43,
							CoveragePctGain: 89.6,
							FindingGain:     1,
						},
					},
				},
				CoverageGainRatio: 7.95,
				PeakExecsPerSec:   310000,
			},
			DecompileAll: client.DecompileAllResponse{
				TotalSamples:          1,
				AllVerifiedSSA:        true,
				AllGotoFree:           true,
				AllEquivalent:         true,
				AvgInstReductionPct:   84.9,
				TotalMBACollapsed:     3,
				TotalOpaqueEliminated: 1,
				TotalDeadInstsRemoved: 38,
				Items: []client.DecompileItemResponse{
					{
						SampleID:         &sid,
						Title:            "WASM MBA Checksum",
						FrontendLabel:    "wasm",
						InstReductionPct: 84.9,
						Report: client.DecompileReport{
							Frontend:          "Wasm",
							FunctionName:      "checksum",
							SSAVerifiedBefore: true,
							SSAVerifiedAfter:  true,
							GotoCount:         0,
							Metrics: client.OptMetrics{
								InstsBefore:                53,
								InstsAfter:                 8,
								BlocksBefore:               7,
								BlocksAfter:                4,
								MBAPatternsCollapsed:       3,
								OpaquePredicatesEliminated: 1,
								DeadInstsRemoved:           38,
							},
							PseudoRust:  "fn checksum(arg0: i32) -> i32 {\n    return arg0 + 1;\n}",
							PseudoC:     "int32_t checksum(int32_t arg0) {\n    return arg0 + 1;\n}",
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
				BaselineFindings:          0,
				PeakExecsPerSec:           310000,
				DecompiledSamples:         5,
				AvgInstReductionPct:       84.9,
				TotalMBACollapsed:         18,
				TotalOpaqueEliminated:     3,
				TotalGotoCount:            0,
				AllSemanticEquivalent:     true,
				VaultValid:                true,
				VaultTreeSize:             10,
			},
		},
		Stress: &orchestrator.DecompileStressResult{
			Workers:                8,
			RequestsPerWorker:      10,
			TotalRequests:          80,
			SucceededRequests:      80,
			FailedRequests:         0,
			DurationMs:             160.5,
			DecompilationsPerSec:   498.44,
			MinLatencyMs:           0.8,
			MeanLatencyMs:          12.1,
			P50LatencyMs:           11.5,
			P95LatencyMs:           24.2,
			P99LatencyMs:           31.0,
			MaxLatencyMs:           35.4,
			EquivalencePassedCount: 80,
			ZeroGotoCount:          80,
			SSAVerifiedCount:       80,
			EquivalencePassRatePct: 100,
			ZeroGotoRatePct:        100,
			AllEquivalent:          true,
			AllZeroGoto:            true,
			SampleCounts:           map[string]int{"wasm_mba_checksum": 16},
		},
		VaultCheck: &client.VaultVerificationReport{
			Valid:                   true,
			TreeSize:                10,
			RootHashHex:             strings.Repeat("f", 64),
			PublicKeyHex:            strings.Repeat("e", 64),
			SignatureValid:          true,
			RootRecomputedMatch:     true,
			AllInclusionProofsValid: true,
			ConsistencyProofValid:   true,
			VerifiedLeaves:          10,
			STH: client.SignedTreeHead{
				TreeSize:     10,
				RootHashHex:  strings.Repeat("f", 64),
				SignatureHex: strings.Repeat("d", 128),
				PublicKeyHex: strings.Repeat("e", 64),
			},
		},
	}
}

func TestRenderAllFormatsAndAttribution(t *testing.T) {
	t.Parallel()

	bundle := sampleBundle("ok")

	ascii, err := RenderASCII(bundle)
	if err != nil {
		t.Fatalf("RenderASCII: %v", err)
	}
	for _, want := range []string{
		client.AuthorAttribution,
		"HYPERION-FORGE",
		"framed-protocol",
		"wasm_mba_checksum",
		"fn checksum(arg0: i32)",
		"498.44 decompilations/sec",
		"VERIFIED (TAMPER-EVIDENT SEAL INTACT)",
	} {
		if !strings.Contains(ascii, want) {
			t.Fatalf("ASCII report missing %q:\n%s", want, ascii)
		}
	}

	md, err := RenderMarkdown(bundle)
	if err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	for _, want := range []string{
		client.AuthorAttribution,
		"| Target | Baseline Edges |",
		"`wasm_mba_checksum`",
		"```rust",
		"```c",
		"498.44 decompilations/sec",
		strings.Repeat("f", 64),
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("Markdown report missing %q", want)
		}
	}

	rawJSON, err := RenderJSON(bundle)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var decoded orchestrator.ForgeBundle
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("RenderJSON invalid JSON: %v", err)
	}
	if decoded.Author != client.AuthorAttribution || decoded.Stress == nil || decoded.Stress.TotalRequests != 80 {
		t.Fatalf("decoded JSON mismatch: %+v", decoded)
	}
}

func TestRenderHTMLXSSEscapingAndZeroExternalAssets(t *testing.T) {
	t.Parallel()

	probe := `<script>alert("xss")</script>`
	bundle := sampleBundle(probe)

	htmlOut, err := RenderHTML(bundle)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}

	if strings.Contains(htmlOut, probe) {
		t.Fatal("HTML report did NOT escape raw <script> XSS payload")
	}
	if !strings.Contains(htmlOut, "&lt;script&gt;") {
		t.Fatal("HTML report missing escaped &lt;script&gt; content")
	}
	for _, forbidden := range []string{"<script", "http://", "https://", "fonts.googleapis.com", "cdn.jsdelivr"} {
		if strings.Contains(strings.ToLower(htmlOut), forbidden) {
			t.Fatalf("standalone HTML report contains forbidden external/script reference %q", forbidden)
		}
	}
	if !strings.Contains(htmlOut, client.AuthorAttribution) {
		t.Fatal("HTML report missing author attribution")
	}
}

func TestRenderNilBundleErrors(t *testing.T) {
	t.Parallel()
	if _, err := RenderASCII(nil); err == nil {
		t.Fatal("expected RenderASCII(nil) error")
	}
	if _, err := RenderMarkdown(nil); err == nil {
		t.Fatal("expected RenderMarkdown(nil) error")
	}
	if _, err := RenderJSON(nil); err == nil {
		t.Fatal("expected RenderJSON(nil) error")
	}
	if _, err := RenderHTML(nil); err == nil {
		t.Fatal("expected RenderHTML(nil) error")
	}
}

func TestRenderWithoutStressSectionAndFallbackVault(t *testing.T) {
	t.Parallel()

	bundle := sampleBundle("clean")
	bundle.Stress = nil
	bundle.VaultCheck = nil
	bundle.Showcase.VaultVerification = client.VaultVerificationReport{
		Valid:       true,
		TreeSize:    7,
		RootHashHex: strings.Repeat("c", 64),
	}

	ascii, err := RenderASCII(bundle)
	if err != nil {
		t.Fatalf("RenderASCII: %v", err)
	}
	if strings.Contains(ascii, "[3] CONCURRENT") {
		t.Fatal("ASCII report should omit stress section when Stress == nil")
	}
	if !strings.Contains(ascii, strings.Repeat("c", 64)) {
		t.Fatal("ASCII report did not fall back to Showcase.VaultVerification")
	}

	md, err := RenderMarkdown(bundle)
	if err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	if strings.Contains(md, "Concurrent Go->Rust") {
		t.Fatal("Markdown report should omit stress section when Stress == nil")
	}

	htmlOut, err := RenderHTML(bundle)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	if strings.Contains(htmlOut, "Concurrent Go") {
		t.Fatal("HTML report should omit stress section when Stress == nil")
	}
	if strings.Contains(htmlOut, `style="`) {
		t.Fatal("standalone HTML report should avoid inline style attributes")
	}
}

func TestFormatHelpers(t *testing.T) {
	t.Parallel()

	if got := formatRate(1_500_000); got != "1.50M" {
		t.Fatalf("formatRate(1.5M) = %q", got)
	}
	if got := formatRate(245_000); got != "245.0k" {
		t.Fatalf("formatRate(245k) = %q", got)
	}
	if got := formatRate(42.5); got != "42.5" {
		t.Fatalf("formatRate(42.5) = %q", got)
	}
	if got := shortHex("abcdef123456", 6); got != "abcdef..." {
		t.Fatalf("shortHex = %q", got)
	}
	if got := truncate("abcdefghij", 7); got != "abcd..." {
		t.Fatalf("truncate = %q", got)
	}
}
