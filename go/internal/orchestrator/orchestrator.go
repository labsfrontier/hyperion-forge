// Package orchestrator coordinates full HYPERION-FORGE comparative QA fuzzing,
// universal 3-frontend decompilation showcases, independent cryptographic vault
// verification, and bounded concurrent Go->Rust decompilation stress benchmarks.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/limitless-mario/hyperion-forge/go/internal/client"
)

const (
	// DefaultStressWorkers is the default worker goroutine pool size for decompile stress tests.
	DefaultStressWorkers = 8
	// DefaultStressRequestsPerWorker is the default requests per worker for decompile stress tests.
	DefaultStressRequestsPerWorker = 10
	maxStressWorkers               = 64
	maxStressRequestsPerWorker     = 1000
)

// StressSampleIDs lists all 5 built-in universal decompiler showcase programs across
// WebAssembly 1.0 (wasm), StackBC (stack_bc), and RegBC (reg_bc).
var StressSampleIDs = []string{
	"wasm_mba_checksum",
	"regbc_obfuscated_auth",
	"stackbc_switch_dispatcher",
	"wasm_fibonacci_loop",
	"regbc_nested_diamond",
}

// DecompileStressResult summarizes a bounded concurrent Go->Rust decompilation load run.
type DecompileStressResult struct {
	Workers                int            `json:"workers"`
	RequestsPerWorker      int            `json:"requests_per_worker"`
	TotalRequests          int            `json:"total_requests"`
	SucceededRequests      int            `json:"succeeded_requests"`
	FailedRequests         int            `json:"failed_requests"`
	DurationMs             float64        `json:"duration_ms"`
	DecompilationsPerSec   float64        `json:"decompilations_per_sec"`
	MinLatencyMs           float64        `json:"min_latency_ms"`
	MeanLatencyMs          float64        `json:"mean_latency_ms"`
	P50LatencyMs           float64        `json:"p50_latency_ms"`
	P95LatencyMs           float64        `json:"p95_latency_ms"`
	P99LatencyMs           float64        `json:"p99_latency_ms"`
	MaxLatencyMs           float64        `json:"max_latency_ms"`
	EquivalencePassedCount int            `json:"equivalence_passed_count"`
	ZeroGotoCount          int            `json:"zero_goto_count"`
	SSAVerifiedCount       int            `json:"ssa_verified_count"`
	EquivalencePassRatePct float64        `json:"equivalence_pass_rate_pct"`
	ZeroGotoRatePct        float64        `json:"zero_goto_rate_pct"`
	AllEquivalent          bool           `json:"all_equivalent"`
	AllZeroGoto            bool           `json:"all_zero_goto"`
	SampleCounts           map[string]int `json:"sample_counts"`
	FirstError             string         `json:"first_error,omitempty"`
}

// ForgeBundle is the unified executive payload produced by RunFullShowcase (with
// optional concurrent decompile stress metrics) and rendered by internal/report.
type ForgeBundle struct {
	GeneratedAtRFC3339 string                          `json:"generated_at_rfc3339"`
	Author             string                          `json:"author"`
	Platform           string                          `json:"platform"`
	ControlPlane       string                          `json:"control_plane"`
	Version            string                          `json:"version"`
	GoVersion          string                          `json:"go_version"`
	EngineURL          string                          `json:"engine_url"`
	EngineHealth       *client.HealthResponse          `json:"engine_health,omitempty"`
	Showcase           *client.ShowcaseReport          `json:"showcase,omitempty"`
	VaultCheck         *client.VaultVerificationReport `json:"vault_check,omitempty"`
	Stress             *DecompileStressResult          `json:"stress,omitempty"`
}

// ShowcaseSummary is the compact cached telemetry summary exposed via GET /api/v1/control/status.
type ShowcaseSummary struct {
	HasShowcase            bool    `json:"has_showcase"`
	HasCompare             bool    `json:"has_compare"`
	HasDecompile           bool    `json:"has_decompile"`
	Seed                   uint64  `json:"seed"`
	BudgetExecs            int     `json:"budget_execs"`
	UpdatedAtRFC3339       string  `json:"updated_at_rfc3339"`
	TotalBaselineEdges     int     `json:"total_baseline_edges"`
	TotalFrontierEdges     int     `json:"total_frontier_edges"`
	TotalBaselineFindings  int     `json:"total_baseline_findings"`
	TotalFrontierFindings  int     `json:"total_frontier_findings"`
	FrontierWinsAllTargets bool    `json:"frontier_wins_all_targets"`
	SamplesDecompiled      int     `json:"samples_decompiled"`
	AvgInstReductionPct    float64 `json:"avg_inst_reduction_pct"`
	TotalMBACollapsed      int     `json:"total_mba_collapsed"`
	TotalOpaqueEliminated  int     `json:"total_opaque_eliminated"`
	MaxGotoCount           int     `json:"max_goto_count"`
	AllEquivPassed         bool    `json:"all_equiv_passed"`
	VaultValid             bool    `json:"vault_valid"`
	VaultLeafCount         int     `json:"vault_leaf_count"`
	VaultRootHex           string  `json:"vault_root_hex"`
}

// Orchestrator drives hyperion-core campaigns, universal decompilations, vault checks,
// and concurrent stress benchmarks while maintaining a thread-safe cache for reports.
type Orchestrator struct {
	cli *client.Client

	mu           sync.RWMutex
	cachedBundle *ForgeBundle
	cachedCmp    *client.FuzzCompareResponse
	cachedDecAll *client.DecompileAllResponse
	cachedItems  map[string]client.DecompileItemResponse
	updatedAt    time.Time
}

// New constructs an Orchestrator backed by the given hyperion-core Client.
func New(cli *client.Client) (*Orchestrator, error) {
	if cli == nil {
		return nil, errors.New("hyperion-core client must not be nil")
	}
	return &Orchestrator{
		cli:         cli,
		cachedItems: make(map[string]client.DecompileItemResponse),
	}, nil
}

// Client returns the underlying hyperion-core HTTP/SSE client.
func (o *Orchestrator) Client() *client.Client {
	return o.cli
}

// RunFullShowcase orchestrates the full 4-target Baseline-vs-Frontier QA fuzzing
// benchmark + all 5 universal 3-frontend decompilations + an independent cryptographic
// BLAKE3/Ed25519 vault verification check into a unified ForgeBundle.
func (o *Orchestrator) RunFullShowcase(ctx context.Context, seed uint64, budget int) (*ForgeBundle, error) {
	if budget <= 0 {
		budget = client.DefaultBudget
	}

	health, err := o.cli.Health(ctx)
	if err != nil {
		return nil, fmt.Errorf("engine health check before showcase: %w", err)
	}

	seedVal := seed
	budgetVal := budget
	showcase, err := o.cli.RunShowcase(ctx, client.ShowcaseRequest{
		Seed:   &seedVal,
		Budget: &budgetVal,
	})
	if err != nil {
		return nil, fmt.Errorf("run unified showcase: %w", err)
	}

	vaultCheck, err := o.cli.VerifyVault(ctx)
	if err != nil {
		return nil, fmt.Errorf("independent vault verification: %w", err)
	}
	if !vaultCheck.Valid {
		return nil, fmt.Errorf("cryptographic audit vault verification failed: %v", vaultCheck.Errors)
	}

	now := time.Now().UTC()
	bundle := &ForgeBundle{
		GeneratedAtRFC3339: now.Format(time.RFC3339),
		Author:             client.AuthorAttribution,
		Platform:           client.PlatformName,
		ControlPlane:       client.ControlPlaneName,
		Version:            client.Version,
		GoVersion:          runtime.Version(),
		EngineURL:          o.cli.BaseURL(),
		EngineHealth:       health,
		Showcase:           showcase,
		VaultCheck:         vaultCheck,
	}

	o.storeFullBundle(bundle, now)
	return cloneBundle(bundle), nil
}

// RunDecompileStress fans bounded concurrent POST /api/v1/decompile/sample requests
// across all 5 showcase programs into live hyperion-core, measuring throughput,
// p50/p95/p99 latency, and verifying 100% semantic equivalence and goto_count == 0.
func (o *Orchestrator) RunDecompileStress(ctx context.Context, workers, requestsPerWorker int) (*DecompileStressResult, error) {
	if workers <= 0 {
		workers = DefaultStressWorkers
	}
	if workers > maxStressWorkers {
		workers = maxStressWorkers
	}
	if requestsPerWorker <= 0 {
		requestsPerWorker = DefaultStressRequestsPerWorker
	}
	if requestsPerWorker > maxStressRequestsPerWorker {
		requestsPerWorker = maxStressRequestsPerWorker
	}

	totalRequests := workers * requestsPerWorker
	type workerResult struct {
		latenciesMs []float64
		succeeded   int
		failed      int
		equivOK     int
		zeroGoto    int
		ssaOK       int
		samples     map[string]int
		firstErr    string
	}

	results := make([]workerResult, workers)
	start := time.Now()

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		workerID := w
		go func() {
			defer wg.Done()
			local := workerResult{
				latenciesMs: make([]float64, 0, requestsPerWorker),
				samples:     make(map[string]int, len(StressSampleIDs)),
			}
			for i := 0; i < requestsPerWorker; i++ {
				if err := ctx.Err(); err != nil {
					local.failed++
					if local.firstErr == "" {
						local.firstErr = err.Error()
					}
					continue
				}
				sampleID := StressSampleIDs[(workerID+i)%len(StressSampleIDs)]
				reqStart := time.Now()
				resp, err := o.cli.DecompileSample(ctx, sampleID)
				elapsedMs := float64(time.Since(reqStart).Nanoseconds()) / 1e6
				local.latenciesMs = append(local.latenciesMs, elapsedMs)

				if err != nil {
					local.failed++
					if local.firstErr == "" {
						local.firstErr = fmt.Sprintf("sample %s: %v", sampleID, err)
					}
					continue
				}

				local.succeeded++
				local.samples[sampleID]++
				if resp.Report.Equivalence.Passed {
					local.equivOK++
				}
				if resp.Report.GotoCount == 0 {
					local.zeroGoto++
				}
				if resp.Report.SSAVerifiedBefore && resp.Report.SSAVerifiedAfter {
					local.ssaOK++
				}
			}
			results[workerID] = local
		}()
	}
	wg.Wait()

	totalDur := time.Since(start)
	durMs := float64(totalDur.Nanoseconds()) / 1e6
	if durMs <= 0 {
		durMs = 0.001
	}

	agg := &DecompileStressResult{
		Workers:           workers,
		RequestsPerWorker: requestsPerWorker,
		TotalRequests:     totalRequests,
		DurationMs:        round2(durMs),
		SampleCounts:      make(map[string]int, len(StressSampleIDs)),
	}

	allLatencies := make([]float64, 0, totalRequests)
	var latSum float64
	for _, r := range results {
		agg.SucceededRequests += r.succeeded
		agg.FailedRequests += r.failed
		agg.EquivalencePassedCount += r.equivOK
		agg.ZeroGotoCount += r.zeroGoto
		agg.SSAVerifiedCount += r.ssaOK
		if agg.FirstError == "" && r.firstErr != "" {
			agg.FirstError = r.firstErr
		}
		for sampleID, count := range r.samples {
			agg.SampleCounts[sampleID] += count
		}
		for _, lat := range r.latenciesMs {
			allLatencies = append(allLatencies, lat)
			latSum += lat
		}
	}

	agg.DecompilationsPerSec = round2(float64(agg.SucceededRequests) / (durMs / 1000.0))

	if len(allLatencies) > 0 {
		slices.Sort(allLatencies)
		agg.MinLatencyMs = round3(allLatencies[0])
		agg.MaxLatencyMs = round3(allLatencies[len(allLatencies)-1])
		agg.MeanLatencyMs = round3(latSum / float64(len(allLatencies)))
		agg.P50LatencyMs = round3(percentile(allLatencies, 0.50))
		agg.P95LatencyMs = round3(percentile(allLatencies, 0.95))
		agg.P99LatencyMs = round3(percentile(allLatencies, 0.99))
	}

	if agg.SucceededRequests > 0 {
		agg.EquivalencePassRatePct = round2(float64(agg.EquivalencePassedCount) * 100.0 / float64(agg.SucceededRequests))
		agg.ZeroGotoRatePct = round2(float64(agg.ZeroGotoCount) * 100.0 / float64(agg.SucceededRequests))
	}
	agg.AllEquivalent = agg.FailedRequests == 0 && agg.SucceededRequests == totalRequests && agg.EquivalencePassedCount == agg.SucceededRequests
	agg.AllZeroGoto = agg.FailedRequests == 0 && agg.SucceededRequests == totalRequests && agg.ZeroGotoCount == agg.SucceededRequests

	// Attach stress result to cached bundle if present.
	o.mu.Lock()
	if o.cachedBundle != nil {
		stressCopy := cloneStress(agg)
		o.cachedBundle.Stress = stressCopy
	}
	o.mu.Unlock()

	return agg, nil
}

// AttachStress attaches a completed DecompileStressResult onto a ForgeBundle and updates the cache.
func (o *Orchestrator) AttachStress(bundle *ForgeBundle, stress *DecompileStressResult) {
	if bundle != nil {
		bundle.Stress = cloneStress(stress)
	}
	o.mu.Lock()
	if o.cachedBundle != nil {
		o.cachedBundle.Stress = cloneStress(stress)
	}
	o.mu.Unlock()
}

// RecordShowcase caches a showcase report observed via the HTTP proxy.
func (o *Orchestrator) RecordShowcase(showcase *client.ShowcaseReport) {
	if showcase == nil {
		return
	}
	now := time.Now().UTC()
	showcaseCopy := *showcase
	vaultCopy := showcase.VaultVerification
	bundle := &ForgeBundle{
		GeneratedAtRFC3339: now.Format(time.RFC3339),
		Author:             client.AuthorAttribution,
		Platform:           client.PlatformName,
		ControlPlane:       client.ControlPlaneName,
		Version:            client.Version,
		GoVersion:          runtime.Version(),
		EngineURL:          o.cli.BaseURL(),
		Showcase:           &showcaseCopy,
		VaultCheck:         &vaultCopy,
	}
	o.storeFullBundle(bundle, now)
}

// RecordCompare caches a comparative fuzzing benchmark observed via the HTTP proxy.
func (o *Orchestrator) RecordCompare(cmp *client.FuzzCompareResponse) {
	if cmp == nil {
		return
	}
	cmpCopy := *cmp
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cachedCmp = &cmpCopy
	o.updatedAt = time.Now().UTC()
	if o.cachedBundle != nil && o.cachedBundle.Showcase != nil {
		o.cachedBundle.Showcase.FuzzCompare = cmpCopy
	}
}

// RecordDecompileAll caches a batch universal decompilation response observed via the HTTP proxy.
func (o *Orchestrator) RecordDecompileAll(dec *client.DecompileAllResponse) {
	if dec == nil {
		return
	}
	decCopy := *dec
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cachedDecAll = &decCopy
	o.updatedAt = time.Now().UTC()
	for _, item := range dec.Items {
		if item.SampleID != nil && *item.SampleID != "" {
			o.cachedItems[*item.SampleID] = item
		}
	}
	if o.cachedBundle != nil && o.cachedBundle.Showcase != nil {
		o.cachedBundle.Showcase.DecompileAll = decCopy
	}
}

// RecordDecompileItem caches a single decompilation response observed via the HTTP proxy.
func (o *Orchestrator) RecordDecompileItem(item *client.DecompileItemResponse) {
	if item == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	key := item.Report.FunctionName
	if item.SampleID != nil && *item.SampleID != "" {
		key = *item.SampleID
	}
	if key != "" {
		o.cachedItems[key] = *item
	}
	o.updatedAt = time.Now().UTC()
}

// ClearCache clears cached showcase, compare, and decompile state (e.g. on POST /api/v1/reset).
func (o *Orchestrator) ClearCache() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cachedBundle = nil
	o.cachedCmp = nil
	o.cachedDecAll = nil
	o.cachedItems = make(map[string]client.DecompileItemResponse)
	o.updatedAt = time.Time{}
}

// CachedBundle returns a defensive copy of the most recently cached ForgeBundle, or nil.
func (o *Orchestrator) CachedBundle() *ForgeBundle {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return cloneBundle(o.cachedBundle)
}

// CachedSummary returns a compact ShowcaseSummary reflecting cached showcase, compare,
// or decompile state, or nil if no activity has been cached yet.
func (o *Orchestrator) CachedSummary() *ShowcaseSummary {
	o.mu.RLock()
	defer o.mu.RUnlock()

	if o.cachedBundle == nil && o.cachedCmp == nil && o.cachedDecAll == nil && len(o.cachedItems) == 0 {
		return nil
	}

	summary := &ShowcaseSummary{
		UpdatedAtRFC3339: o.updatedAt.UTC().Format(time.RFC3339),
	}

	if o.cachedBundle != nil && o.cachedBundle.Showcase != nil {
		s := o.cachedBundle.Showcase
		summary.HasShowcase = true
		summary.HasCompare = true
		summary.HasDecompile = true
		summary.Seed = s.Seed
		summary.BudgetExecs = s.BudgetExecs
		summary.TotalBaselineEdges = s.FuzzCompare.Benchmark.TotalBaselineEdges
		summary.TotalFrontierEdges = s.FuzzCompare.Benchmark.TotalFrontierEdges
		summary.TotalBaselineFindings = s.FuzzCompare.Benchmark.TotalBaselineFindings
		summary.TotalFrontierFindings = s.FuzzCompare.Benchmark.TotalFrontierFindings
		summary.FrontierWinsAllTargets = s.FuzzCompare.Benchmark.FrontierWinsAllTargets
		summary.SamplesDecompiled = s.DecompileAll.TotalSamples
		summary.AvgInstReductionPct = s.DecompileAll.AvgInstReductionPct
		summary.TotalMBACollapsed = s.DecompileAll.TotalMBACollapsed
		summary.TotalOpaqueEliminated = s.DecompileAll.TotalOpaqueEliminated
		summary.MaxGotoCount = maxGotoCount(s.DecompileAll.Items)
		summary.AllEquivPassed = s.DecompileAll.AllEquivalent
		if o.cachedBundle.VaultCheck != nil {
			summary.VaultValid = o.cachedBundle.VaultCheck.Valid
			summary.VaultLeafCount = o.cachedBundle.VaultCheck.TreeSize
			summary.VaultRootHex = o.cachedBundle.VaultCheck.RootHashHex
		} else {
			summary.VaultValid = s.VaultVerification.Valid
			summary.VaultLeafCount = s.VaultVerification.TreeSize
			summary.VaultRootHex = s.VaultVerification.RootHashHex
		}
		return summary
	}

	if o.cachedCmp != nil {
		b := o.cachedCmp.Benchmark
		summary.HasCompare = true
		summary.Seed = b.Seed
		summary.BudgetExecs = b.BudgetExecs
		summary.TotalBaselineEdges = b.TotalBaselineEdges
		summary.TotalFrontierEdges = b.TotalFrontierEdges
		summary.TotalBaselineFindings = b.TotalBaselineFindings
		summary.TotalFrontierFindings = b.TotalFrontierFindings
		summary.FrontierWinsAllTargets = b.FrontierWinsAllTargets
		summary.VaultLeafCount = o.cachedCmp.VaultReceipt.TreeSize
		summary.VaultRootHex = o.cachedCmp.VaultReceipt.RootHashHex
	}

	if o.cachedDecAll != nil {
		d := o.cachedDecAll
		summary.HasDecompile = true
		summary.SamplesDecompiled = d.TotalSamples
		summary.AvgInstReductionPct = d.AvgInstReductionPct
		summary.TotalMBACollapsed = d.TotalMBACollapsed
		summary.TotalOpaqueEliminated = d.TotalOpaqueEliminated
		summary.MaxGotoCount = maxGotoCount(d.Items)
		summary.AllEquivPassed = d.AllEquivalent
		if d.VaultReceipt.TreeSize >= summary.VaultLeafCount {
			summary.VaultLeafCount = d.VaultReceipt.TreeSize
			summary.VaultRootHex = d.VaultReceipt.RootHashHex
		}
	} else if len(o.cachedItems) > 0 {
		summary.HasDecompile = true
		summary.SamplesDecompiled = len(o.cachedItems)
		summary.AllEquivPassed = true
		var redSum float64
		for _, item := range o.cachedItems {
			redSum += item.InstReductionPct
			summary.TotalMBACollapsed += item.Report.Metrics.MBAPatternsCollapsed
			summary.TotalOpaqueEliminated += item.Report.Metrics.OpaquePredicatesEliminated
			if item.Report.GotoCount > summary.MaxGotoCount {
				summary.MaxGotoCount = item.Report.GotoCount
			}
			if !item.Report.Equivalence.Passed {
				summary.AllEquivPassed = false
			}
			if item.VaultReceipt.TreeSize >= summary.VaultLeafCount {
				summary.VaultLeafCount = item.VaultReceipt.TreeSize
				summary.VaultRootHex = item.VaultReceipt.RootHashHex
			}
		}
		summary.AvgInstReductionPct = round2(redSum / float64(len(o.cachedItems)))
	}

	return summary
}

func (o *Orchestrator) storeFullBundle(bundle *ForgeBundle, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	prevStress := (*DecompileStressResult)(nil)
	if o.cachedBundle != nil && bundle.Stress == nil {
		prevStress = cloneStress(o.cachedBundle.Stress)
	}
	copied := cloneBundle(bundle)
	if copied != nil && copied.Stress == nil && prevStress != nil {
		copied.Stress = prevStress
	}
	o.cachedBundle = copied
	if copied != nil && copied.Showcase != nil {
		cmpCopy := copied.Showcase.FuzzCompare
		decCopy := copied.Showcase.DecompileAll
		o.cachedCmp = &cmpCopy
		o.cachedDecAll = &decCopy
		for _, item := range decCopy.Items {
			if item.SampleID != nil && *item.SampleID != "" {
				o.cachedItems[*item.SampleID] = item
			}
		}
	}
	o.updatedAt = now
}

func maxGotoCount(items []client.DecompileItemResponse) int {
	maxVal := 0
	for _, item := range items {
		if item.Report.GotoCount > maxVal {
			maxVal = item.Report.GotoCount
		}
	}
	return maxVal
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 || p <= 0 {
		return sorted[0]
	}
	if p >= 1 {
		return sorted[len(sorted)-1]
	}
	rank := p * float64(len(sorted)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo < 0 {
		lo = 0
	}
	if hi >= len(sorted) {
		hi = len(sorted) - 1
	}
	if lo == hi {
		return sorted[lo]
	}
	frac := rank - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func cloneStress(in *DecompileStressResult) *DecompileStressResult {
	if in == nil {
		return nil
	}
	out := *in
	if in.SampleCounts != nil {
		out.SampleCounts = make(map[string]int, len(in.SampleCounts))
		for k, v := range in.SampleCounts {
			out.SampleCounts[k] = v
		}
	}
	return &out
}

func cloneBundle(in *ForgeBundle) *ForgeBundle {
	if in == nil {
		return nil
	}
	out := *in
	if in.EngineHealth != nil {
		h := *in.EngineHealth
		out.EngineHealth = &h
	}
	if in.Showcase != nil {
		s := *in.Showcase
		out.Showcase = &s
	}
	if in.VaultCheck != nil {
		v := *in.VaultCheck
		out.VaultCheck = &v
	}
	out.Stress = cloneStress(in.Stress)
	return &out
}
