# HYPERION-FORGE — Rust ↔ Go IPC & Web Studio Wire Protocol (`v1`)

**Author:** LIMITLESS (Barbu Mario-Mihael)  
**Components:** `hyperion-core` (Rust `#![forbid(unsafe_code)]` 3-crate workspace: `qa-fuzzer` Frontier Developer-QA Fuzzing Engine, `universal-decompiler` 3-Frontend SSA IR Lifter & MBA Deobfuscator, and RFC 6962 BLAKE3/Ed25519 Cryptographic Audit Vault) ↔ `hyperion-ctl` (Pure-Go zero-dependency Orchestrator, IPC Supervisor, Concurrent Decompilation Stress Engine, Executive Report Generator & Embedded Web Studio Server)  
**Transport:** Loopback HTTP/1.1 (`application/json`, `text/html`, `text/markdown`) + Server-Sent Events (`text/event-stream`)  
**Serialization:** Canonical `snake_case` JSON across all Rust, Go, and Web Studio endpoints.  
**Ethical Scope:** 100% sandboxed in-process Developer-QA differential fuzzing on safe `#![forbid(unsafe_code)]` Rust trait harnesses and defensive compiler/deobfuscation research on WebAssembly 1.0 (`.wasm`), `StackBC`, and `RegBC` bytecode — zero external binary attacking, zero memory corruption, zero exploit/malware generation.

---

## 1. Process Startup & Supervision Handshake (`hyperion-ctl` → `hyperion-core`)

When `hyperion-ctl` launches `hyperion-core` in managed mode (`showcase` or `serve` without `--engine-url`), it supervises the compiled Rust binary as an isolated child process:

1. **Spawn Command:**
   ```sh
   hyperion-core serve --bind 127.0.0.1:0
   ```
   Port `0` allocates an ephemeral loopback TCP port from the OS kernel with zero port collisions.
2. **Discovery Line (`stderr`):**
   Immediately after binding its listener and before accepting connections, `hyperion-core` writes and flushes a single canonical handshake banner to `stderr`:
   ```text
   HYPERION_FORGE_LISTEN=127.0.0.1:<port>
   ```
3. **Readiness Gate:**
   `hyperion-ctl` parses `HYPERION_FORGE_LISTEN=<addr>` from `stderr`, constructs `http://<addr>`, and verifies liveness via `GET /api/v1/health` (`HTTP 200`, `status == "ok"`).
4. **Binary Auto-Discovery Order (`DiscoverEngineBinary`):**
   1. Explicit `--engine-bin <path>` CLI flag
   2. `HYPERION_CORE_BIN` environment variable
   3. Repository-relative release/debug paths (`./rust/target/release/hyperion-core`, `../rust/target/release/hyperion-core`, and matching `debug` paths)
   4. `hyperion-core` resolved from `PATH`
5. **Graceful Teardown (Zero Zombies):**
   On shutdown (`Close()`, `SIGINT`, `SIGTERM`), `hyperion-ctl` sends `SIGTERM` to `hyperion-core`, waits for clean exit, escalates to `SIGKILL` on timeout, and always reaps the child process.

---

## 2. Canonical Endpoint Index (14 API Endpoints + Embedded Studio)

| # | Method | Path | Owner | Content-Type | Purpose |
|---|---|---|---|---|---|
| 1 | `GET` | `/api/v1/health` | Rust `hyperion-core` | `application/json` | Engine liveness, author, fuzz/decompile counts, Merkle root, Ed25519 pubkey & uptime |
| 2 | `GET` | `/api/v1/fuzz/targets` | Rust `hyperion-core` | `application/json` | Catalog of all 4 safe Developer-QA fuzz harnesses |
| 3 | `POST` | `/api/v1/fuzz/campaign` | Rust `hyperion-core` | `application/json` | Executes a single target campaign (`BaselineRandom` or `FrontierHybrid`) + vault receipt |
| 4 | `POST` | `/api/v1/fuzz/compare` | Rust `hyperion-core` | `application/json` | Runs full 4-target Baseline vs Frontier comparative benchmark + vault receipt |
| 5 | `GET` | `/api/v1/decompile/samples` | Rust `hyperion-core` | `application/json` | Catalog of all 5 multi-frontend showcase programs (`wasm`, `stack_bc`, `reg_bc`) |
| 6 | `POST` | `/api/v1/decompile/sample` | Rust `hyperion-core` | `application/json` | Decompiles one showcase sample (disasm, SSA, MBA metrics, CFG/DomTree, Pseudo-Rust/C, equiv) |
| 7 | `POST` | `/api/v1/decompile/all` | Rust `hyperion-core` | `application/json` | Decompiles all 5 showcase programs across all 3 frontends with aggregate metrics |
| 8 | `POST` | `/api/v1/decompile/custom` | Rust `hyperion-core` | `application/json` | Lifts, deobfuscates, structures, and verifies caller-supplied hex bytecode |
| 9 | `POST` | `/api/v1/showcase` | Rust `hyperion-core` | `application/json` | Unified run: 4-target comparative fuzzing + 5-sample decompilation + cryptographic vault seal |
| 10 | `GET` | `/api/v1/vault/verify` | Rust `hyperion-core` | `application/json` | Full RFC 6962 BLAKE3 Merkle inclusion/consistency + Ed25519 STH verification |
| 11 | `POST` | `/api/v1/reset` | Rust `hyperion-core` | `application/json` | Resets engine state and re-initializes the audit vault cleanly |
| 12 | `GET` | `/api/v1/stream` | Rust `hyperion-core` (unbuffered Go proxy) | `text/event-stream` | Real-time SSE telemetry stream (`fuzz`, `compare`, `decompile`, `showcase`, `vault`) |
| 13 | `GET` | `/api/v1/control/status` | Go `hyperion-ctl` | `application/json` | Combined Go control-plane + Rust engine status, Go version & cached showcase summary |
| 14 | `GET` | `/api/v1/control/report` | Go `hyperion-ctl` | `text/html` / `text/markdown` / `application/json` | Downloadable Executive Report (`?format=html\|md\|json`, auto-runs showcase if cache empty) |

### Embedded Web Studio Security Headers & Strict CSP Contract

`hyperion-ctl serve` embeds `go/internal/webui/static/{index.html,app.css,app.js}` via `//go:embed static/*` and serves `/`, `/app.css`, and `/app.js` with strict zero-CDN defense-in-depth headers:

- `Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`

Static asset invariants enforced by `make check-web` and CI (`web-studio` job):
- Zero external CDNs, zero Google Fonts, zero external `https?://` URLs (only SVG namespace URI `http://www.w3.org/2000/svg` in `app.js`).
- Zero XSS sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `new Function`).
- Zero inline `style=` or `on*=` attributes in `index.html` and zero `.style.` mutations in `app.js`.
- All `/api/v1/*` routes (except `/api/v1/control/*`) reverse-proxy directly to `hyperion-core`, with unbuffered `http.Flusher` SSE streaming on `/api/v1/stream`, automatic cache updates on `/api/v1/showcase`, `/api/v1/fuzz/compare`, `/api/v1/decompile/all`, `/api/v1/decompile/sample`, and cache invalidation on `/api/v1/reset`.

---

## 3. Canonical Defaults & Domain Catalogs

### 3.1 Engine Defaults & Bounds
- **`author`:** `"LIMITLESS (Barbu Mario-Mihael)"`
- **`service`:** `"hyperion-core"` / **`control_plane`:** `"hyperion-ctl"`
- **`seed`:** `2026`
- **`budget`:** `4000` (max API budget: `50000`)
- **`max_custom_bytecode_bytes`:** `262144` (`256 KiB`)

### 3.2 Built-In Developer-QA Fuzz Targets (`4`)
1. `framed-protocol` — 4-byte magic (`HYPR`) + version + flags + length + TLV state machine + trailing IEEE CRC-32 checksum.
2. `differential-codec` — Reference vs Fast VarInt/RLE/Back-Reference differential specification oracle.
3. `expr-grammar` — Recursive expression grammar parser + reference evaluator vs peephole-optimized AST equivalence oracle.
4. `concolic-gate` — Multi-branch 32-bit arithmetic/XOR bit-vector guards + CRC-32 barrier.

### 3.3 UCB1 Bandit Mutation Operators (`12`)
`bit_flip_1`, `byte_flip`, `arith_delta`, `interesting_values`, `havoc_block`, `splice`, `dictionary_insert`, `i2s_replace`, `tlv_crc_structure`, `grammar_ast_mutate`, `grammar_crossover`, `concolic_assist`.

### 3.4 Universal Decompiler Frontends (`3`) & Showcase Samples (`5`)
- **Frontends:** `wasm` (WebAssembly 1.0 `\0asm\x01\0\0\0`), `stack_bc` (Virtual Stack Bytecode `STBC`), `reg_bc` (3-Address Register Bytecode `RGBC`).
- **Showcase Samples:**
  1. `wasm_mba_checksum` (`wasm`) — MBA addition + De Morgan AND + opaque predicate `(seed ^ seed) == 0` + checksum loop.
  2. `regbc_obfuscated_auth` (`reg_bc`) — De Morgan MBA + 2 opaque predicates + nested `if/else` + `while` loop.
  3. `stackbc_switch_dispatcher` (`stack_bc`) — MBA expressions + multi-way `switch` dispatcher.
  4. `wasm_fibonacci_loop` (`wasm`) — Iterative WebAssembly Fibonacci `while` loop.
  5. `regbc_nested_diamond` (`reg_bc`) — Nested diamond control flow with compound short-circuit `&&` conditions.

---

## 4. Detailed Endpoint Payloads (`snake_case` JSON)

### 4.1 `GET /api/v1/health`

Response (`200 OK`, `HealthResponse`):
```json
{
  "status": "ok",
  "service": "hyperion-core",
  "version": "0.1.0",
  "author": "LIMITLESS (Barbu Mario-Mihael)",
  "fuzz_targets": 4,
  "decompile_samples": 5,
  "vault_tree_size": 10,
  "vault_root_hex": "<64-hex BLAKE3 Merkle root>",
  "vault_public_key_hex": "<64-hex Ed25519 verifying key>",
  "uptime_ms": 1420
}
```

---

### 4.2 `GET /api/v1/fuzz/targets`

Response (`200 OK`, `FuzzTargetsResponse`):
```json
{
  "targets": [
    {
      "id": "framed-protocol",
      "description": "Framed binary protocol with 4B magic, TLV state machine, and IEEE CRC-32",
      "estimated_edges": 48,
      "initial_seed_count": 2,
      "dictionary_tokens": 8
    }
  ]
}
```

---

### 4.3 `POST /api/v1/fuzz/campaign`

Request (`application/json`):
```json
{
  "target_id": "framed-protocol",
  "mode": "frontier_hybrid",
  "seed": 2026,
  "budget": 4000
}
```
(`mode` accepts `frontier_hybrid`, `frontier`, `baseline_random`, or `baseline`; defaults to `frontier_hybrid`.)

Response (`200 OK`, `FuzzCampaignResponse`):
```json
{
  "report": {
    "target_id": "framed-protocol",
    "mode": "FrontierHybrid",
    "executions": 4000,
    "duration_ms": 23,
    "execs_per_sec": 173913.0,
    "unique_edges": 46,
    "total_possible_edges": 48,
    "coverage_pct": 95.83,
    "corpus_size": 31,
    "findings_count": 12,
    "unique_findings": 1,
    "minimized_reproducers": [
      {
        "signature": {
          "target_id": "framed-protocol",
          "invariant_id": "PROTO-INV-01",
          "summary": "TLV frame state invariant mismatch under valid CRC-32"
        },
        "discovered_at_exec": 312,
        "original_len": 44,
        "minimized_len": 19,
        "reduction_pct": 56.82,
        "minimized_hex": "48595052...",
        "minimized_utf8_preview": "HYPR...",
        "minimized_bytes": [72, 89, 80, 82],
        "input_blake3": "<64-hex BLAKE3 digest>"
      }
    ],
    "coverage_timeline": [
      {
        "execution": 200,
        "unique_edges": 28,
        "coverage_pct": 58.33,
        "corpus_size": 19,
        "findings_count": 0
      }
    ],
    "bandit_stats": [
      {
        "operator": "I2sReplace",
        "name": "i2s_replace",
        "pulls": 340,
        "edges_discovered": 18,
        "findings_discovered": 1,
        "mean_reward": 0.421,
        "ucb_score": 0.489
      }
    ],
    "concolic_solves": 4,
    "i2s_hits": 11,
    "coverage_snapshot": {
      "map_size": 65536,
      "unique_edges": 46,
      "unique_edge_buckets": 114,
      "total_possible_edges": 48,
      "coverage_pct": 95.83,
      "rarest_edges": [
        {
          "edge_id": 14821,
          "frequency": 1,
          "observed_buckets_mask": 1
        }
      ],
      "bitmap_blake3": "<64-hex BLAKE3 digest>"
    }
  },
  "vault_receipt": {
    "leaf_index": 0,
    "kind": "fuzz_campaign",
    "subject_id": "framed-protocol",
    "leaf_hash_hex": "<64-hex>",
    "root_hash_hex": "<64-hex>",
    "tree_size": 1,
    "signature_hex": "<128-hex>",
    "inclusion_path_hex": []
  }
}
```

---

### 4.4 `POST /api/v1/fuzz/compare`

Request (`application/json`, empty body or `{}` allowed):
```json
{
  "seed": 2026,
  "budget": 4000
}
```

Response (`200 OK`, `FuzzCompareResponse`):
```json
{
  "benchmark": {
    "seed": 2026,
    "budget_execs": 4000,
    "comparisons": [
      {
        "target_id": "framed-protocol",
        "baseline": { "...": "CampaignReport (BaselineRandom)" },
        "frontier": { "...": "CampaignReport (FrontierHybrid)" },
        "edge_gain": 43,
        "coverage_pct_gain": 89.58,
        "finding_gain": 1
      }
    ],
    "total_baseline_edges": 20,
    "total_frontier_edges": 159,
    "total_baseline_findings": 0,
    "total_frontier_findings": 4,
    "frontier_wins_all_targets": true
  },
  "coverage_gain_ratio": 7.95,
  "peak_execs_per_sec": 324000.0,
  "vault_receipt": { "...": "VaultEntryReceipt" }
}
```

---

### 4.5 `GET /api/v1/decompile/samples`

Response (`200 OK`, `DecompileSamplesResponse`):
```json
{
  "samples": [
    {
      "id": "wasm_mba_checksum",
      "title": "WASM 1.0 MBA Checksum & Opaque Predicate Loop",
      "description": "WebAssembly 1.0 binary with MBA addition, De Morgan AND, opaque decoy branch, and loop",
      "frontend": "wasm",
      "bytecode_len": 134,
      "bytecode_hex": "0061736d01000000...",
      "bytecode_blake3": "<64-hex>",
      "test_vector_count": 6
    }
  ]
}
```

---

### 4.6 `POST /api/v1/decompile/sample` & `POST /api/v1/decompile/custom`

Sample Request (`POST /api/v1/decompile/sample`):
```json
{
  "sample_id": "wasm_mba_checksum"
}
```

Custom Request (`POST /api/v1/decompile/custom`):
```json
{
  "frontend": "wasm",
  "bytecode_hex": "0061736d01000000..."
}
```

Response (`200 OK`, `DecompileItemResponse`; `sample_id` is `null` for `/custom`):
```json
{
  "sample_id": "wasm_mba_checksum",
  "title": "WASM 1.0 MBA Checksum & Opaque Predicate Loop",
  "description": "...",
  "frontend_label": "wasm",
  "inst_reduction_pct": 84.91,
  "report": {
    "frontend": "Wasm",
    "function_name": "mba_checksum",
    "bytecode_len": 134,
    "bytecode_blake3": "<64-hex>",
    "raw_disassembly": "0000: local.get 0\n...",
    "ssa_ir_before": "bb0:\n  v2 = xor v0, v0\n...",
    "ssa_ir_after": "bb0:\n  ...",
    "ssa_verified_before": true,
    "ssa_verified_after": true,
    "metrics": {
      "insts_before": 53,
      "insts_after": 8,
      "blocks_before": 7,
      "blocks_after": 4,
      "mba_patterns_collapsed": 3,
      "opaque_predicates_eliminated": 1,
      "dead_insts_removed": 38,
      "constants_folded": 5,
      "cse_eliminated": 2,
      "fixpoint_iterations": 3
    },
    "inferred_types": {
      "v0": "I32",
      "v1": "I32",
      "v4": "Bool"
    },
    "cfg_before": {
      "entry": 0,
      "nodes": [
        {
          "id": 0,
          "label": "bb0",
          "insts": ["v2 = xor v0, v0"],
          "terminator": "br v3 ? bb1 : bb2",
          "idom": null,
          "dom_children": [1, 2, 3],
          "is_loop_header": false
        }
      ],
      "edges": [
        {
          "from": 0,
          "to": 1,
          "label": "then",
          "is_back_edge": false
        }
      ]
    },
    "cfg_after": { "...": "CfgGraphSnapshot" },
    "goto_count": 0,
    "pseudo_rust": "fn mba_checksum(arg0: i32, arg1: i32) -> i32 {\n    ...\n}\n",
    "pseudo_c": "int32_t mba_checksum(int32_t arg0, int32_t arg1) {\n    ...\n}\n",
    "equivalence": {
      "passed": true,
      "vectors_tested": 6,
      "cases": [
        {
          "inputs": [7, 4],
          "before": 42,
          "after": 42,
          "matched": true
        }
      ]
    }
  },
  "vault_receipt": { "...": "VaultEntryReceipt" }
}
```

---

### 4.7 `POST /api/v1/decompile/all`

Response (`200 OK`, `DecompileAllResponse`):
```json
{
  "total_samples": 5,
  "all_verified_ssa": true,
  "all_goto_free": true,
  "all_equivalent": true,
  "avg_inst_reduction_pct": 74.54,
  "total_mba_collapsed": 18,
  "total_opaque_eliminated": 3,
  "total_dead_insts_removed": 124,
  "items": [ { "...": "DecompileItemResponse" } ],
  "vault_receipt": { "...": "VaultEntryReceipt" }
}
```

---

### 4.8 `POST /api/v1/showcase`

Request (`application/json`, optional fields):
```json
{
  "seed": 2026,
  "budget": 4000
}
```

Response (`200 OK`, `ShowcaseReport`):
```json
{
  "generated_at_utc": "2026-12-13T17:20:00Z",
  "author": "LIMITLESS (Barbu Mario-Mihael)",
  "seed": 2026,
  "budget_execs": 4000,
  "duration_ms": 148,
  "fuzz_compare": { "...": "FuzzCompareResponse" },
  "decompile_all": { "...": "DecompileAllResponse" },
  "kpi": {
    "frontier_coverage_gain_ratio": 7.95,
    "frontier_total_edges": 159,
    "baseline_total_edges": 20,
    "frontier_findings": 4,
    "baseline_findings": 0,
    "peak_execs_per_sec": 324000.0,
    "decompiled_samples": 5,
    "avg_inst_reduction_pct": 74.54,
    "total_mba_collapsed": 18,
    "total_opaque_eliminated": 3,
    "total_goto_count": 0,
    "all_semantic_equivalent": true,
    "vault_valid": true,
    "vault_tree_size": 10
  },
  "vault_verification": { "...": "VaultVerificationReport" },
  "vault_receipt": { "...": "VaultEntryReceipt" }
}
```

---

### 4.9 `GET /api/v1/vault/verify`

Response (`200 OK`, `VaultVerificationReport`):
```json
{
  "valid": true,
  "tree_size": 10,
  "root_hash_hex": "<64-hex BLAKE3 Merkle root>",
  "public_key_hex": "<64-hex Ed25519 verifying key>",
  "signature_valid": true,
  "root_recomputed_match": true,
  "all_inclusion_proofs_valid": true,
  "consistency_proof_valid": true,
  "verified_leaves": 10,
  "sth": {
    "tree_size": 10,
    "timestamp_utc": "2026-12-13T17:20:00Z",
    "timestamp_unix_ms": 1797182400000,
    "root_hash_hex": "<64-hex>",
    "signature_hex": "<128-hex Ed25519 signature>",
    "public_key_hex": "<64-hex>"
  },
  "entries": [
    {
      "index": 0,
      "kind": "fuzz_compare",
      "subject_id": "seed-2026",
      "summary": "4/4 frontier sweep (159 vs 20 edges)",
      "payload_blake3": "<64-hex>",
      "leaf_hash_hex": "<64-hex>",
      "timestamp_utc": "2026-12-13T17:20:00Z"
    }
  ],
  "errors": []
}
```

---

### 4.10 `POST /api/v1/reset`

Response (`200 OK`, `ResetResponse`):
```json
{
  "status": "reset",
  "vault_tree_size": 0,
  "vault_root_hex": "<64-hex empty BLAKE3 Merkle root>",
  "vault_public_key_hex": "<64-hex Ed25519 verifying key>"
}
```

---

### 4.11 `GET /api/v1/stream` (Server-Sent Events)

Response (`200 OK`, `Content-Type: text/event-stream`, `Cache-Control: no-cache`, unbuffered `http.Flusher` proxy in `hyperion-ctl`):
```text
event: vault
data: {"event_type":"vault","timestamp_utc":"2026-12-13T17:20:00Z","summary":"SSE stream connected","subject_id":"stream","vault_tree_size":10,"vault_root_hex":"<64-hex>"}

event: compare
data: {"event_type":"compare","timestamp_utc":"2026-12-13T17:20:01Z","summary":"Frontier +7.9x edges (4/4 invariants)","subject_id":"all-targets","vault_tree_size":11,"vault_root_hex":"<64-hex>"}

event: decompile
data: {"event_type":"decompile","timestamp_utc":"2026-12-13T17:20:01Z","summary":"Decompiled 5/5 samples (-74.5% avg insts, goto=0)","subject_id":"all-samples","vault_tree_size":12,"vault_root_hex":"<64-hex>"}
```
Named SSE events: `fuzz`, `compare`, `decompile`, `showcase`, `vault`.

---

### 4.12 `GET /api/v1/control/status` (Go Control Plane)

Response (`200 OK`):
```json
{
  "status": "ok",
  "author": "LIMITLESS (Barbu Mario-Mihael)",
  "platform": "HYPERION-FORGE",
  "control_plane": "hyperion-ctl",
  "version": "1.0.0",
  "go_version": "go1.27.3",
  "engine_url": "http://127.0.0.1:41902",
  "engine_healthy": true,
  "engine": { "...": "HealthResponse (Section 4.1, omitted if unreachable)" },
  "cached_showcase": {
    "has_showcase": true,
    "has_compare": true,
    "has_decompile": true,
    "seed": 2026,
    "budget_execs": 4000,
    "updated_at_rfc3339": "2026-12-13T17:20:00Z",
    "total_baseline_edges": 20,
    "total_frontier_edges": 159,
    "total_baseline_findings": 0,
    "total_frontier_findings": 4,
    "frontier_wins_all_targets": true,
    "samples_decompiled": 5,
    "avg_inst_reduction_pct": 74.54,
    "total_mba_collapsed": 18,
    "total_opaque_eliminated": 3,
    "max_goto_count": 0,
    "all_equiv_passed": true,
    "vault_valid": true,
    "vault_leaf_count": 10,
    "vault_root_hex": "<64-hex>"
  }
}
```
(`cached_showcase` is omitted prior to any showcase, compare, or decompile run.)

---

### 4.13 `GET /api/v1/control/report` (Go Control Plane)

Query Parameters:
- `format=html|md|json` (defaults to `html`)

Returns a downloadable (`Content-Disposition: attachment`) self-contained executive report credited to `LIMITLESS (Barbu Mario-Mihael)` with zero external assets and `html/template` XSS escaping. Automatically runs a fresh showcase if the control-plane cache is empty.

---

## 5. Error Envelope & Cryptographic Vault Invariants

### Error Envelope
All 4xx/5xx API errors from `hyperion-core` return canonical JSON:
```json
{
  "error": "invalid_request",
  "message": "descriptive validation or engine message"
}
```

### RFC 6962 Domain-Separated BLAKE3 Merkle Tree & Ed25519 STH
- **Leaf Hash:** `BLAKE3(0x00 || canonical_payload_bytes)`
- **Interior Node Hash:** `BLAKE3(0x01 || left_32B || right_32B)`
- **Empty Tree Root:** `BLAKE3(b"")`
- **Ed25519 Signed Tree Head (STH):** Ed25519 signature over `b"HYPERION-FORGE-STH-V1\0" || tree_size_be_u64 || timestamp_unix_ms_be_u64 || root_hash_32B`, verified with constant-time digest comparison (`subtle::ConstantTimeEq`) and `ZeroizeOnDrop` key hygiene in Rust.
