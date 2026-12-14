// Package client provides a zero-dependency pure-Go HTTP/JSON and SSE client,
// wire types, and child-process supervisor for the Rust hyperion-core daemon.
//
// Author: LIMITLESS (Barbu Mario-Mihael)
package client

import "fmt"

const (
	// AuthorAttribution is the canonical author credit embedded in reports and status responses.
	AuthorAttribution = "LIMITLESS (Barbu Mario-Mihael)"

	// PlatformName is the canonical platform banner name.
	PlatformName = "HYPERION-FORGE"

	// ControlPlaneName identifies this Go orchestration binary.
	ControlPlaneName = "hyperion-ctl"

	// Version is the semantic version of hyperion-ctl.
	Version = "1.0.0"

	// DefaultSeed is the default deterministic PRNG seed for QA fuzzing benchmarks.
	DefaultSeed uint64 = 2026

	// DefaultBudget is the default per-target, per-mode execution budget.
	DefaultBudget int = 4000
)

// APIErrorBody mirrors rust/src/error.rs ApiErrorBody (`{error, message}`).
type APIErrorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// APIError represents a non-2xx HTTP response returned by hyperion-core.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	RawBody    string
}

// Error implements the error interface.
func (e *APIError) Error() string {
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("hyperion-core HTTP %d (%s): %s", e.StatusCode, e.Code, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("hyperion-core HTTP %d: %s", e.StatusCode, e.Message)
	}
	if e.RawBody != "" {
		return fmt.Sprintf("hyperion-core HTTP %d: %s", e.StatusCode, e.RawBody)
	}
	return fmt.Sprintf("hyperion-core HTTP %d", e.StatusCode)
}

// HealthResponse mirrors GET /api/v1/health.
type HealthResponse struct {
	Status            string `json:"status"`
	Service           string `json:"service"`
	Version           string `json:"version"`
	Author            string `json:"author"`
	FuzzTargets       int    `json:"fuzz_targets"`
	DecompileSamples  int    `json:"decompile_samples"`
	VaultTreeSize     int    `json:"vault_tree_size"`
	VaultRootHex      string `json:"vault_root_hex"`
	VaultPublicKeyHex string `json:"vault_public_key_hex"`
	UptimeMs          uint64 `json:"uptime_ms"`
}

// FuzzTargetInfo mirrors rust/src/model.rs FuzzTargetInfo.
type FuzzTargetInfo struct {
	ID               string `json:"id"`
	Description      string `json:"description"`
	EstimatedEdges   int    `json:"estimated_edges"`
	InitialSeedCount int    `json:"initial_seed_count"`
	DictionaryTokens int    `json:"dictionary_tokens"`
}

// FuzzTargetsResponse mirrors GET /api/v1/fuzz/targets.
type FuzzTargetsResponse struct {
	Targets []FuzzTargetInfo `json:"targets"`
}

// FuzzCampaignRequest mirrors POST /api/v1/fuzz/campaign request payload.
type FuzzCampaignRequest struct {
	TargetID string  `json:"target_id"`
	Mode     *string `json:"mode,omitempty"`
	Seed     *uint64 `json:"seed,omitempty"`
	Budget   *int    `json:"budget,omitempty"`
}

// FindingSignature mirrors qa_fuzzer::FindingSignature.
type FindingSignature struct {
	TargetID    string `json:"target_id"`
	InvariantID string `json:"invariant_id"`
	Summary     string `json:"summary"`
}

// MinimizedReproducer mirrors qa_fuzzer::MinimizedReproducer.
// MinimizedBytes uses []int because Rust serde_json encodes Vec<u8> as a JSON integer array.
type MinimizedReproducer struct {
	Signature            FindingSignature `json:"signature"`
	DiscoveredAtExec     int              `json:"discovered_at_exec"`
	OriginalLen          int              `json:"original_len"`
	MinimizedLen         int              `json:"minimized_len"`
	ReductionPct         float64          `json:"reduction_pct"`
	MinimizedHex         string           `json:"minimized_hex"`
	MinimizedUTF8Preview string           `json:"minimized_utf8_preview"`
	MinimizedBytes       []int            `json:"minimized_bytes"`
	InputBlake3          string           `json:"input_blake3"`
}

// CoveragePoint mirrors qa_fuzzer::CoveragePoint.
type CoveragePoint struct {
	Execution     int     `json:"execution"`
	UniqueEdges   int     `json:"unique_edges"`
	CoveragePct   float64 `json:"coverage_pct"`
	CorpusSize    int     `json:"corpus_size"`
	FindingsCount int     `json:"findings_count"`
}

// OperatorStats mirrors qa_fuzzer::OperatorStats.
type OperatorStats struct {
	Operator           string  `json:"operator"`
	Name               string  `json:"name"`
	Pulls              uint64  `json:"pulls"`
	EdgesDiscovered    uint64  `json:"edges_discovered"`
	FindingsDiscovered uint64  `json:"findings_discovered"`
	MeanReward         float64 `json:"mean_reward"`
	UCBScore           float64 `json:"ucb_score"`
}

// EdgeRarityEntry mirrors qa_fuzzer::coverage::EdgeRarityEntry.
type EdgeRarityEntry struct {
	EdgeID              uint16 `json:"edge_id"`
	Frequency           uint32 `json:"frequency"`
	ObservedBucketsMask uint8  `json:"observed_buckets_mask"`
}

// CoverageSnapshot mirrors qa_fuzzer::coverage::CoverageSnapshot.
type CoverageSnapshot struct {
	MapSize            int               `json:"map_size"`
	UniqueEdges        int               `json:"unique_edges"`
	UniqueEdgeBuckets  int               `json:"unique_edge_buckets"`
	TotalPossibleEdges int               `json:"total_possible_edges"`
	CoveragePct        float64           `json:"coverage_pct"`
	RarestEdges        []EdgeRarityEntry `json:"rarest_edges"`
	BitmapBlake3       string            `json:"bitmap_blake3"`
}

// CampaignReport mirrors qa_fuzzer::CampaignReport.
type CampaignReport struct {
	TargetID             string                `json:"target_id"`
	Mode                 string                `json:"mode"`
	Executions           int                   `json:"executions"`
	DurationMs           uint64                `json:"duration_ms"`
	ExecsPerSec          float64               `json:"execs_per_sec"`
	UniqueEdges          int                   `json:"unique_edges"`
	TotalPossibleEdges   int                   `json:"total_possible_edges"`
	CoveragePct          float64               `json:"coverage_pct"`
	CorpusSize           int                   `json:"corpus_size"`
	FindingsCount        int                   `json:"findings_count"`
	UniqueFindings       int                   `json:"unique_findings"`
	MinimizedReproducers []MinimizedReproducer `json:"minimized_reproducers"`
	CoverageTimeline     []CoveragePoint       `json:"coverage_timeline"`
	BanditStats          []OperatorStats       `json:"bandit_stats"`
	ConcolicSolves       int                   `json:"concolic_solves"`
	I2SHits              int                   `json:"i2s_hits"`
	CoverageSnapshot     CoverageSnapshot      `json:"coverage_snapshot"`
}

// FuzzCampaignResponse mirrors POST /api/v1/fuzz/campaign response payload.
type FuzzCampaignResponse struct {
	Report       CampaignReport    `json:"report"`
	VaultReceipt VaultEntryReceipt `json:"vault_receipt"`
}

// FuzzCompareRequest mirrors POST /api/v1/fuzz/compare request payload.
type FuzzCompareRequest struct {
	Seed   *uint64 `json:"seed,omitempty"`
	Budget *int    `json:"budget,omitempty"`
}

// TargetComparison mirrors qa_fuzzer::TargetComparison.
type TargetComparison struct {
	TargetID        string         `json:"target_id"`
	Baseline        CampaignReport `json:"baseline"`
	Frontier        CampaignReport `json:"frontier"`
	EdgeGain        int64          `json:"edge_gain"`
	CoveragePctGain float64        `json:"coverage_pct_gain"`
	FindingGain     int64          `json:"finding_gain"`
}

// ComparativeBenchmarkReport mirrors qa_fuzzer::ComparativeBenchmarkReport.
type ComparativeBenchmarkReport struct {
	Seed                   uint64             `json:"seed"`
	BudgetExecs            int                `json:"budget_execs"`
	Comparisons            []TargetComparison `json:"comparisons"`
	TotalBaselineEdges     int                `json:"total_baseline_edges"`
	TotalFrontierEdges     int                `json:"total_frontier_edges"`
	TotalBaselineFindings  int                `json:"total_baseline_findings"`
	TotalFrontierFindings  int                `json:"total_frontier_findings"`
	FrontierWinsAllTargets bool               `json:"frontier_wins_all_targets"`
}

// FuzzCompareResponse mirrors POST /api/v1/fuzz/compare response payload.
type FuzzCompareResponse struct {
	Benchmark         ComparativeBenchmarkReport `json:"benchmark"`
	CoverageGainRatio float64                    `json:"coverage_gain_ratio"`
	PeakExecsPerSec   float64                    `json:"peak_execs_per_sec"`
	VaultReceipt      VaultEntryReceipt          `json:"vault_receipt"`
}

// DecompileSampleInfo mirrors rust/src/model.rs DecompileSampleInfo.
type DecompileSampleInfo struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Description     string `json:"description"`
	Frontend        string `json:"frontend"`
	BytecodeLen     int    `json:"bytecode_len"`
	BytecodeHex     string `json:"bytecode_hex"`
	BytecodeBlake3  string `json:"bytecode_blake3"`
	TestVectorCount int    `json:"test_vector_count"`
}

// DecompileSamplesResponse mirrors GET /api/v1/decompile/samples.
type DecompileSamplesResponse struct {
	Samples []DecompileSampleInfo `json:"samples"`
}

// DecompileSampleRequest mirrors POST /api/v1/decompile/sample request payload.
type DecompileSampleRequest struct {
	SampleID string `json:"sample_id"`
}

// DecompileCustomRequest mirrors POST /api/v1/decompile/custom request payload.
type DecompileCustomRequest struct {
	Frontend    string `json:"frontend"`
	BytecodeHex string `json:"bytecode_hex"`
}

// OptMetrics mirrors universal_decompiler::OptMetrics.
type OptMetrics struct {
	InstsBefore                int `json:"insts_before"`
	InstsAfter                 int `json:"insts_after"`
	BlocksBefore               int `json:"blocks_before"`
	BlocksAfter                int `json:"blocks_after"`
	MBAPatternsCollapsed       int `json:"mba_patterns_collapsed"`
	OpaquePredicatesEliminated int `json:"opaque_predicates_eliminated"`
	DeadInstsRemoved           int `json:"dead_insts_removed"`
	ConstantsFolded            int `json:"constants_folded"`
	CSEEliminated              int `json:"cse_eliminated"`
	FixpointIterations         int `json:"fixpoint_iterations"`
}

// InstReductionPct computes the instruction reduction percentage in [0, 100].
func (m OptMetrics) InstReductionPct() float64 {
	if m.InstsBefore <= 0 {
		return 0
	}
	reduced := m.InstsBefore - m.InstsAfter
	if reduced < 0 {
		reduced = 0
	}
	return float64(reduced) * 100.0 / float64(m.InstsBefore)
}

// CfgNode mirrors universal_decompiler::emit::CfgNodeJson.
type CfgNode struct {
	ID           uint32   `json:"id"`
	Label        string   `json:"label"`
	Insts        []string `json:"insts"`
	Terminator   string   `json:"terminator"`
	IDom         *uint32  `json:"idom"`
	DomChildren  []uint32 `json:"dom_children"`
	IsLoopHeader bool     `json:"is_loop_header"`
}

// CfgEdge mirrors universal_decompiler::emit::CfgEdgeJson.
type CfgEdge struct {
	From       uint32 `json:"from"`
	To         uint32 `json:"to"`
	Label      string `json:"label"`
	IsBackEdge bool   `json:"is_back_edge"`
}

// CfgGraphSnapshot mirrors universal_decompiler::CfgGraphSnapshot.
type CfgGraphSnapshot struct {
	Entry uint32    `json:"entry"`
	Nodes []CfgNode `json:"nodes"`
	Edges []CfgEdge `json:"edges"`
}

// EquivalenceCase mirrors universal_decompiler::EquivalenceCase.
type EquivalenceCase struct {
	Inputs  []int64 `json:"inputs"`
	Before  *int64  `json:"before"`
	After   *int64  `json:"after"`
	Matched bool    `json:"matched"`
}

// SemanticEquivalenceReport mirrors universal_decompiler::SemanticEquivalenceReport.
type SemanticEquivalenceReport struct {
	Passed        bool              `json:"passed"`
	VectorsTested int               `json:"vectors_tested"`
	Cases         []EquivalenceCase `json:"cases"`
}

// DecompileReport mirrors universal_decompiler::DecompileReport.
type DecompileReport struct {
	Frontend          string                    `json:"frontend"`
	FunctionName      string                    `json:"function_name"`
	BytecodeLen       int                       `json:"bytecode_len"`
	BytecodeBlake3    string                    `json:"bytecode_blake3"`
	RawDisassembly    string                    `json:"raw_disassembly"`
	SSAIRBefore       string                    `json:"ssa_ir_before"`
	SSAIRAfter        string                    `json:"ssa_ir_after"`
	SSAVerifiedBefore bool                      `json:"ssa_verified_before"`
	SSAVerifiedAfter  bool                      `json:"ssa_verified_after"`
	Metrics           OptMetrics                `json:"metrics"`
	InferredTypes     map[string]string         `json:"inferred_types"`
	CFGBefore         CfgGraphSnapshot          `json:"cfg_before"`
	CFGAfter          CfgGraphSnapshot          `json:"cfg_after"`
	GotoCount         int                       `json:"goto_count"`
	PseudoRust        string                    `json:"pseudo_rust"`
	PseudoC           string                    `json:"pseudo_c"`
	Equivalence       SemanticEquivalenceReport `json:"equivalence"`
}

// DecompileItemResponse mirrors rust/src/model.rs DecompileItemResponse.
type DecompileItemResponse struct {
	SampleID         *string           `json:"sample_id"`
	Title            string            `json:"title"`
	Description      string            `json:"description"`
	FrontendLabel    string            `json:"frontend_label"`
	InstReductionPct float64           `json:"inst_reduction_pct"`
	Report           DecompileReport   `json:"report"`
	VaultReceipt     VaultEntryReceipt `json:"vault_receipt"`
}

// DecompileAllResponse mirrors POST /api/v1/decompile/all response payload.
type DecompileAllResponse struct {
	TotalSamples          int                     `json:"total_samples"`
	AllVerifiedSSA        bool                    `json:"all_verified_ssa"`
	AllGotoFree           bool                    `json:"all_goto_free"`
	AllEquivalent         bool                    `json:"all_equivalent"`
	AvgInstReductionPct   float64                 `json:"avg_inst_reduction_pct"`
	TotalMBACollapsed     int                     `json:"total_mba_collapsed"`
	TotalOpaqueEliminated int                     `json:"total_opaque_eliminated"`
	TotalDeadInstsRemoved int                     `json:"total_dead_insts_removed"`
	Items                 []DecompileItemResponse `json:"items"`
	VaultReceipt          VaultEntryReceipt       `json:"vault_receipt"`
}

// ShowcaseRequest mirrors POST /api/v1/showcase request payload.
type ShowcaseRequest struct {
	Seed   *uint64 `json:"seed,omitempty"`
	Budget *int    `json:"budget,omitempty"`
}

// ShowcaseKpi mirrors rust/src/model.rs ShowcaseKpi.
type ShowcaseKpi struct {
	FrontierCoverageGainRatio float64 `json:"frontier_coverage_gain_ratio"`
	FrontierTotalEdges        int     `json:"frontier_total_edges"`
	BaselineTotalEdges        int     `json:"baseline_total_edges"`
	FrontierFindings          int     `json:"frontier_findings"`
	BaselineFindings          int     `json:"baseline_findings"`
	PeakExecsPerSec           float64 `json:"peak_execs_per_sec"`
	DecompiledSamples         int     `json:"decompiled_samples"`
	AvgInstReductionPct       float64 `json:"avg_inst_reduction_pct"`
	TotalMBACollapsed         int     `json:"total_mba_collapsed"`
	TotalOpaqueEliminated     int     `json:"total_opaque_eliminated"`
	TotalGotoCount            int     `json:"total_goto_count"`
	AllSemanticEquivalent     bool    `json:"all_semantic_equivalent"`
	VaultValid                bool    `json:"vault_valid"`
	VaultTreeSize             int     `json:"vault_tree_size"`
}

// ShowcaseReport mirrors POST /api/v1/showcase response payload.
type ShowcaseReport struct {
	GeneratedAtUTC    string                  `json:"generated_at_utc"`
	Author            string                  `json:"author"`
	Seed              uint64                  `json:"seed"`
	BudgetExecs       int                     `json:"budget_execs"`
	DurationMs        uint64                  `json:"duration_ms"`
	FuzzCompare       FuzzCompareResponse     `json:"fuzz_compare"`
	DecompileAll      DecompileAllResponse    `json:"decompile_all"`
	KPI               ShowcaseKpi             `json:"kpi"`
	VaultVerification VaultVerificationReport `json:"vault_verification"`
	VaultReceipt      VaultEntryReceipt       `json:"vault_receipt"`
}

// SignedTreeHead mirrors rust/src/vault.rs SignedTreeHead.
type SignedTreeHead struct {
	TreeSize        int    `json:"tree_size"`
	TimestampUTC    string `json:"timestamp_utc"`
	TimestampUnixMs uint64 `json:"timestamp_unix_ms"`
	RootHashHex     string `json:"root_hash_hex"`
	SignatureHex    string `json:"signature_hex"`
	PublicKeyHex    string `json:"public_key_hex"`
}

// VaultEntrySummary mirrors rust/src/vault.rs VaultEntrySummary.
type VaultEntrySummary struct {
	Index         int    `json:"index"`
	Kind          string `json:"kind"`
	SubjectID     string `json:"subject_id"`
	Summary       string `json:"summary"`
	PayloadBlake3 string `json:"payload_blake3"`
	LeafHashHex   string `json:"leaf_hash_hex"`
	TimestampUTC  string `json:"timestamp_utc"`
}

// VaultEntryReceipt mirrors rust/src/vault.rs VaultEntryReceipt.
type VaultEntryReceipt struct {
	LeafIndex        int      `json:"leaf_index"`
	Kind             string   `json:"kind"`
	SubjectID        string   `json:"subject_id"`
	LeafHashHex      string   `json:"leaf_hash_hex"`
	RootHashHex      string   `json:"root_hash_hex"`
	TreeSize         int      `json:"tree_size"`
	SignatureHex     string   `json:"signature_hex"`
	InclusionPathHex []string `json:"inclusion_path_hex"`
}

// VaultVerificationReport mirrors GET /api/v1/vault/verify response payload.
type VaultVerificationReport struct {
	Valid                   bool                `json:"valid"`
	TreeSize                int                 `json:"tree_size"`
	RootHashHex             string              `json:"root_hash_hex"`
	PublicKeyHex            string              `json:"public_key_hex"`
	SignatureValid          bool                `json:"signature_valid"`
	RootRecomputedMatch     bool                `json:"root_recomputed_match"`
	AllInclusionProofsValid bool                `json:"all_inclusion_proofs_valid"`
	ConsistencyProofValid   bool                `json:"consistency_proof_valid"`
	VerifiedLeaves          int                 `json:"verified_leaves"`
	STH                     SignedTreeHead      `json:"sth"`
	Entries                 []VaultEntrySummary `json:"entries"`
	Errors                  []string            `json:"errors"`
}

// ResetResponse mirrors POST /api/v1/reset response payload.
type ResetResponse struct {
	Status            string `json:"status"`
	VaultTreeSize     int    `json:"vault_tree_size"`
	VaultRootHex      string `json:"vault_root_hex"`
	VaultPublicKeyHex string `json:"vault_public_key_hex"`
}

// StreamEvent mirrors rust/src/model.rs StreamEvent sent as JSON over GET /api/v1/stream.
type StreamEvent struct {
	EventType     string `json:"event_type"`
	TimestampUTC  string `json:"timestamp_utc"`
	Summary       string `json:"summary"`
	SubjectID     string `json:"subject_id"`
	VaultTreeSize int    `json:"vault_tree_size"`
	VaultRootHex  string `json:"vault_root_hex"`
}

// SSEMessage represents a single decoded Server-Sent Event frame from GET /api/v1/stream.
type SSEMessage struct {
	Event  string
	Data   string
	Parsed *StreamEvent
}
