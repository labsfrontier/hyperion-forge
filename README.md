![HYPERION-FORGE Emblem](assets/emblem.jpg)

# HYPERION-FORGE

**Author:** LIMITLESS (Barbu Mario-Mihael)

**Polyglot Rust + Go Frontier Coverage-Guided Developer-QA Fuzzer (`qa-fuzzer`), Universal 3-Frontend SSA IR Lifter & MBA Algebraic Deobfuscator (`universal-decompiler`), Cryptographic BLAKE3/Ed25519 Audit Vault & Interactive Dark-Ops Web Studio.**

> **100% Defensive Engineering & Program-Comprehension Scope:** `hyperion-forge` is built exclusively for **sandboxed in-process Developer-QA differential fuzzing** over `#![forbid(unsafe_code)]` Rust trait harnesses and **compiler/program-comprehension SSA decompilation & MBA algebraic deobfuscation** across WebAssembly 1.0 (`.wasm`), `StackBC`, and `RegBC` bytecode — **zero native binary exploit hunting, zero memory corruption, and zero exploit or malware generation**.

---

## Polyglot Rust + Go Architecture

`hyperion-forge` pairs a 3-crate `#![forbid(unsafe_code)]` Rust workspace (**`hyperion-core`** = `qa-fuzzer` + `universal-decompiler` + RFC 6962 BLAKE3/Ed25519 Vault + Axum HTTP/SSE API) with a zero-dependency, zero-CGo Go control plane (**`hyperion-ctl`** = Rust process supervisor + concurrent decompilation stress engine + executive reporter + air-gapped 3-tab SVG Web Studio) across a typed loopback HTTP/JSON + unbuffered SSE IPC contract (full spec in [`proto/protocol.md`](proto/protocol.md)):

```text
  Engineer Browser (http://127.0.0.1:8999) / Operator CLI
                            │
                            ▼
  +----------------------------------------------------------------------------------------+
  |  Go Control Plane :: `hyperion-ctl`  (go/ — 0 external deps, CGO_ENABLED=0)            |
  |                                                                                        |
  |  +------------------------------------+  +------------------------------------------+  |
  |  | Embedded Dark-Ops Web Studio       |  | Showcase Orchestrator & Stress Engine    |  |
  |  | (//go:embed static/*, zero-CDN,    |  | - Managed Rust EngineProcess supervisor  |  |
  |  |  zero-innerHTML XSS-free DOM,      |  |   (stderr HYPERION_FORGE_LISTEN sync)    |  |
  |  |  3 WAI-ARIA Tabs: Frontier Fuzzer  |  | - 8-worker concurrent Go->Rust decompile |  |
  |  |  SVG Curves/UCB1, Decompiler       |  |   stress (3.7k+/s, 100% equiv, 0 gotos)  |  |
  |  |  Studio, Live CFG & DomTree SVG)   |  | - Strict CSP / nosniff / DENY headers    |  |
  |  +-----------------+------------------+  +--------------------+---------------------+  |
  |                    |                                          |                        |
  |  +-----------------+------------------------------------------+---------------------+  |
  |  | Executive Reporter (ASCII | Markdown | JSON | Standalone Dark-Ops HTML)          |  |
  |  | Control API: /api/v1/control/status, /api/v1/control/report, Unbuffered SSE      |  |
  |  +----------------------------------------+-----------------------------------------+  |
  +-------------------------------------------|--------------------------------------------+
                                              |
                      Loopback HTTP/1.1 JSON + Unbuffered SSE (/api/v1/*)
                                              |
  +-------------------------------------------v--------------------------------------------+
  |  Rust 3-Crate Workspace :: `hyperion-core`  (rust/ — #![forbid(unsafe_code)])          |
  |                                                                                        |
  |  +---------------------------------------+  +---------------------------------------+  |
  |  | `crates/qa-fuzzer` (33 tests)         |  | `crates/universal-decompiler` (31)    |  |
  |  | - AFL++ 64 KiB edge bitmap & corpus   |  | - 3 Frontends: WASM 1.0, StackBC,     |  |
  |  | - RedQueen I2S comparison logging     |  |   RegBC -> Unified UniIR              |  |
  |  | - Grammar AST & TLV/CRC-32 mutators   |  | - Cooper-Harvey-Kennedy Dominators    |  |
  |  | - UCB1 12-operator Bandit scheduler   |  | - Cytron Minimal SSA + Phi placement  |  |
  |  | - Built-in 32-bit Concolic solver     |  | - 13+ MBA Algebraic Deobfuscator &    |  |
  |  | - Zeller ddmin 1-minimal reproducers  |  |   SCCP opaque-predicate elimination   |  |
  |  |                                       |  | - Type inference + Dream++ goto-free  |  |
  |  |                                       |  |   structurer -> Pseudo-Rust & Pseudo-C|  |
  |  +-------------------+-------------------+  +-------------------+-------------------+  |
  |                      |                                          |                      |
  |  +-------------------v------------------------------------------v-------------------+  |
  |  | Cryptographic Audit Vault (`rust/src/vault.rs`) & Axum 0.8 API (`api.rs`, 20)    |  |
  |  | RFC 6962 Domain-Separated BLAKE3 Merkle Tree + Ed25519 Signed Tree Heads (STH)   |  |
  |  +----------------------------------------------------------------------------------+  |
  +----------------------------------------------------------------------------------------+
```

---

## Innovations & Engineering Capabilities

| Pillar | Crate / Module | Technical Innovation & Verified Metric |
| :--- | :--- | :--- |
| **Coverage-Guided Frontier QA Fuzzer** | `rust/crates/qa-fuzzer` | Combines an AFL++-style 64 KiB edge coverage bitmap, **RedQueen Input-to-State (I2S)** comparison logging, structure-aware **TLV/CRC-32** & **Expression Grammar AST** mutators, a **12-operator UCB1 Multi-Armed Bandit** scheduler, and a built-in pure-Rust **32-bit bit-vector Concolic solver** — beating `BaselineRandom` **7.80x** (`20 -> 156` edges, **4/4** vs **0/4** invariant findings across `framed-protocol`, `differential-codec`, `expr-grammar`, `concolic-gate`, peak **463k+ execs/sec**). |
| **Zeller `ddmin` Minimizer** | `rust/crates/qa-fuzzer` | Automatically delta-debugs every discovered invariant reproducer to a 1-minimal witness (e.g., `differential-codec` shrunk **84B → 11B**, `-86.9%`) stamped with its BLAKE3 digest. |
| **3-Frontend Universal SSA Lifter** | `rust/crates/universal-decompiler` | Lifts **WebAssembly 1.0** (`\0asm\x01\0\0\0`), **StackBC** (`STBC`), and **RegBC** (`RGBC`) into a single unified CFG IR (`UniIR`), computes **Cooper–Harvey–Kennedy Dominator Trees**, and constructs **Cytron Minimal SSA** form with verified $\phi$-node invariants. |
| **13+ MBA Algebraic Deobfuscator & SCCP** | `rust/crates/universal-decompiler` | Collapses Mixed Boolean-Arithmetic identities (e.g., `(x ^ y) + 2*(x & y) -> x + y`, De Morgan AND/OR/XOR obfuscations) and eliminates opaque predicates via Sparse Conditional Constant Propagation (SCCP), slashing IR instruction counts by **74.5% on average** (`18` MBA + `3` opaque predicates + `141` dead instructions removed across 5 samples). |
| **Dream++ Goto-Free Structurer & Equivalence** | `rust/crates/universal-decompiler` | Recovers structured `if`/`else`, `while`, and `switch` trees with **0 `goto` statements** across all 5 programs, emits idiomatic **Pseudo-Rust** and **Pseudo-C**, and validates **100% semantic equivalence** by executing bytecode vs decompiled AST over differential test vectors. |
| **Concurrent Go Control Plane & Vault** | `go/`, `rust/src/vault.rs` | Zero-dependency Go `hyperion-ctl` supervises `hyperion-core`, sustains **3,758+ decompilations/sec** across 8 concurrent workers (`100%` equivalence, `0` gotos), serves the strict-CSP 3-tab SVG Web Studio, and verifies **RFC 6962 BLAKE3 + Ed25519 STH** audit proofs. |

---

## Live Captured Output

### 1. Full Comparative QA Fuzzing, Universal Decompilation & Go→Rust Stress Showcase

Captured verbatim from `./go/bin/hyperion-ctl showcase --engine-bin ./rust/target/release/hyperion-core --seed 2026 --budget 4000 --stress`:

```text
================================================================================================
  HYPERION-FORGE // FRONTIER QA FUZZER & UNIVERSAL 3-FRONTEND SSA DECOMPILER
  Author: LIMITLESS (Barbu Mario-Mihael) | Control Plane: hyperion-ctl 1.0.0 (go1.27.3)
  Generated: 2026-12-13T22:37:03Z | Seed: 2026 | Budget: 4000 execs/mode | Duration: 96 ms
================================================================================================

[1] COMPARATIVE DEVELOPER-QA FUZZING (BaselineRandom vs FrontierHybrid)
------------------------------------------------------------------------------------------------
TARGET               BASELINE       FRONTIER       GAIN      FINDINGS    EXECS/SEC    I2S   CONC 
------------------------------------------------------------------------------------------------
framed-protocol      3 (6.2%)       46 (95.8%)     +43       0 -> 1      225.8k       8     0    
differential-codec   3 (10.0%)      23 (76.7%)     +20       0 -> 1      434.6k       9     0    
expr-grammar         11 (14.5%)     72 (94.7%)     +61       0 -> 1      73.1k        0     0    
concolic-gate        3 (18.8%)      15 (93.8%)     +12       0 -> 1      463.0k       0     35   
------------------------------------------------------------------------------------------------
TOTALS: Baseline=20 edges (0 findings) | Frontier=156 edges (4 findings) | Gain=7.80x | Peak=463.0k/s | WinsAll=true

  Zeller ddmin 1-Minimal Reproducers:
  - [framed-protocol / PROTO_USE_AFTER_CLOSE_DESYNC] 31B -> 31B (0.0% shrink) | blake3=347c5a5c2a4a5865... | hex=485950520286001301036f20d10402d34...
    Invariant: Fast v2 authenticated session parser accepted KeyRotate (tag 0x02) after CloseSession (tag 0x05), diverging from reference state machine
  - [differential-codec / CODEC_DIFF_DIVERGENCE] 84B -> 11B (86.9% shrink) | blake3=989127847d954c8d... | hex=524c45329f22af20fe1e32
    Invariant: Fast VarInt/RLE decoder diverged from reference decoder on overlapping back-reference or multi-byte VarInt run
  - [expr-grammar / EXPR_OPT_EQUIVALENCE_BUG] 61B -> 56B (8.2% shrink) | blake3=ca660bd488d8fe3e... | hex=696620696620797b317d20656c7365207...
    Invariant: Peephole AST optimizer broke equivalence (ref=10, opt=-4)
  - [concolic-gate / CONCOLIC_DEEP_GATE_REACHED] 20B -> 20B (0.0% shrink) | blake3=345e3eef31b649cb... | hex=90a4b5b38f41657a6042f00144776611c...
    Invariant: Satisfied all 5 chained 32-bit bit-vector arithmetic/XOR/bitmask guards and trailing CRC-32 barrier

[2] UNIVERSAL 3-FRONTEND SSA DECOMPILER & MBA DEOBFUSCATION (WASM / StackBC / RegBC)
------------------------------------------------------------------------------------------------
SAMPLE                      FRONTEND  INSTS        DROP%   BLOCKS    MBA   OPQ   GOTO  EQUIV 
------------------------------------------------------------------------------------------------
wasm_mba_checksum           wasm      53 -> 8       84.9%  7 -> 4    3     1     0     100%(6)
regbc_obfuscated_auth       reg_bc    73 -> 10      86.3%  11 -> 7   11    2     0     100%(6)
stackbc_switch_dispatcher   stack_bc  31 -> 4       87.1%  6 -> 6    4     0     0     100%(5)
wasm_fibonacci_loop         wasm      26 -> 6       76.9%  4 -> 4    0     0     0     100%(6)
regbc_nested_diamond        reg_bc    16 -> 10      37.5%  9 -> 9    0     0     0     100%(5)
------------------------------------------------------------------------------------------------
TOTALS: Samples=5 | AvgDrop=74.5% | MBA=18 | Opaque=3 | DeadRemoved=141 | GotoFree=true | AllEquiv=true

  Featured Goto-Free Pseudo-Rust (wasm_mba_checksum / wasm):
    fn wasm_mba_checksum(arg0: i32, arg1: i32) -> i32 {
        let mut v0: i32 = arg0;
        let mut v1: i32 = 0;
        while v1 < arg1 {
            v0 = v0 + (v1 ^ arg0);
            v1 = v1 + 1;
        }
        return v0 & (arg0 | 255);
    }

[3] CONCURRENT Go->Rust DECOMPILATION STRESS ENGINE
------------------------------------------------------------------------------------------------
  Workers: 8 | Requests: 80/80 ok (0 failed) | Wall: 21.28 ms | Throughput: 3758.80 decompilations/sec
  Latency (ms): min=0.684 | mean=1.987 | p50=1.868 | p95=3.166 | p99=3.429 | max=3.664
  Correctness:  Semantic Equivalence=100.00% (80/80) | Zero-Goto=100.00% (80/80) | SSA Verified=80

[4] CRYPTOGRAPHIC BLAKE3 / Ed25519 AUDIT VAULT SEAL
------------------------------------------------------------------------------------------------
  Status:       VERIFIED (TAMPER-EVIDENT SEAL INTACT)
  Merkle Tree:  92 leaves (92 inclusion proofs verified) | Sig=true | RootMatch=true | Consistency=true
  BLAKE3 Root:  881774bab495024e4e479e2c6c6947a78d8f359cd304b28aad626416a34c8cb3
  Ed25519 Pub:  bf62498b0fb30efeb18b16a2927370fae1eed76ebe3453b522b7d027405983ba
  STH Sig:      07d420926798ef6d4690174ec15c4c6a9e36abeb9442ecda85afc594ea85745e...
================================================================================================
```

### 2. Verbatim MBA-Deobfuscated Pseudo-Rust & Pseudo-C (`wasm_mba_checksum`)

Captured verbatim from `./rust/target/release/hyperion-core decompile --sample wasm_mba_checksum` (`53 -> 8` instructions, `-84.9%`, `3` MBA identities + `1` opaque predicate collapsed, `0` gotos, `6/6` equivalence vectors passed):

```text
HYPERION-FORGE DECOMPILE // wasm_mba_checksum [wasm] by LIMITLESS (Barbu Mario-Mihael)
  insts: 53 -> 8 (-84.9%) | blocks: 7 -> 4 | mba: 3 | opaque: 1 | goto: 0 | equiv: true (6 vectors)
--- Pseudo-Rust ---
fn wasm_mba_checksum(arg0: i32, arg1: i32) -> i32 {
    let mut v0: i32 = arg0;
    let mut v1: i32 = 0;
    while v1 < arg1 {
        v0 = v0 + (v1 ^ arg0);
        v1 = v1 + 1;
    }
    return v0 & (arg0 | 255);
}
--- Pseudo-C ---
int32_t wasm_mba_checksum(int32_t arg0, int32_t arg1) {
    int32_t v0 = arg0;
    int32_t v1 = 0;
    while (v1 < arg1) {
        v0 = v0 + (v1 ^ arg0);
        v1 = v1 + 1;
    }
    return v0 & (arg0 | 255);
}
  vault: leaf #0 | root=82bd3ede3cf863e768943e81203bece3df6ec0c48e23eb6eca561ea0f2d2ebd2
```

---

## Quick Start

All build, verification, showcase, and studio commands are automated in the root [`Makefile`](Makefile):

```bash
# Build both Rust 3-crate workspace (hyperion-core) and static pure-Go CLI (hyperion-ctl)
make build

# Run full polyglot verification suite (84 Rust tests + doc check + web gate + 33 Go -race tests incl. 6 live E2E)
make test

# Execute the full comparative QA fuzzing + 5-sample decompilation + Go->Rust stress showcase
make showcase

# Launch the interactive Dark-Ops Web Studio (auto-spawns managed Rust hyperion-core backend)
make serve
# Open http://127.0.0.1:8999 in a browser
```

### Direct CLI Invocations

```bash
# Go Control Plane (hyperion-ctl)
./go/bin/hyperion-ctl showcase --engine-bin ./rust/target/release/hyperion-core --seed 2026 --budget 4000 --stress
./go/bin/hyperion-ctl showcase --engine-bin ./rust/target/release/hyperion-core --report-html forge-report.html --report-md forge-report.md
./go/bin/hyperion-ctl serve --bind 127.0.0.1:8999 --engine-bin ./rust/target/release/hyperion-core

# Rust 3-Crate Engine (hyperion-core)
./rust/target/release/hyperion-core fuzz --target framed-protocol --seed 2026 --budget 4000
./rust/target/release/hyperion-core decompile --sample wasm_mba_checksum
./rust/target/release/hyperion-core decompile --sample regbc_obfuscated_auth
./rust/target/release/hyperion-core verify-vault
```

---

## Security & Assurance Guarantees

- **Rust Memory, Panic & Doc Safety:** `#![forbid(unsafe_code)]` and `missing_docs = "warn"` enforced across all 3 workspace crates (`hyperion-core`, `qa-fuzzer`, `universal-decompiler`) with `[lints.clippy]` denying `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented`, plus `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` passing with **0 warnings**.
- **Zero-Dependency, Zero-CGo Go Control Plane:** `go/go.mod` targets `go 1.24` with **zero `require` statements**, **zero `panic()`** in production packages, clean `gofmt -s` / `go vet`, and static `CGO_ENABLED=0` builds.
- **Race-Free Concurrency & Live E2E Verification:** **117/117 automated tests** pass cleanly (`84` Rust: `33` `qa-fuzzer` + `31` `universal-decompiler` + `20` `hyperion-core` with `-D warnings`; `33` Go under `-race` with 0 data races across 5 packages, including 6 live cross-language Rust↔Go E2E tests).
- **Air-Gapped, XSS-Immune Web Studio:** Embedded via `//go:embed static/*` with **zero external CDNs**, **zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `eval` / inline styles / JS `.style.` mutations** (enforced by `make check-web`), and strict response headers (`Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`).
- **Cryptographic Audit Vault & Dual-Language CI:** Every campaign, decompilation, and showcase run is sealed in an RFC 6962 BLAKE3 Merkle Tree signed with Ed25519 STHs, and validated continuously by [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Repository Layout

```text
hyperion-forge/
├── README.md                              # Architecture, capabilities, verbatim outputs & quick-start
├── LICENSE                                # Proprietary Source-Available Security License (All Rights Reserved)
├── Makefile                               # Unified build, test, check-web, showcase, fuzz, decompile & serve
├── .gitignore                             # Preserves assets/ & *.jpg while ignoring build artifacts
├── .github/workflows/ci.yml               # 3-job Rust + Web Studio Security Gate + Go/E2E GitHub Actions CI
├── assets/
│   └── emblem.jpg                         # HYPERION-FORGE hero emblem
├── proto/
│   └── protocol.md                        # Full 14-endpoint Rust <-> Go HTTP/SSE IPC specification
├── rust/                                  # 3-crate `#![forbid(unsafe_code)]` Rust workspace (`hyperion-core`)
│   ├── Cargo.toml                         # Workspace root (hyperion-core + qa-fuzzer + universal-decompiler)
│   ├── src/                               # Axum 0.8 HTTP/SSE API, service orchestrator, BLAKE3/Ed25519 vault & CLI
│   ├── tests/api_e2e.rs                   # 19 root API/CLI E2E tests (+ 1 doctest)
│   └── crates/
│       ├── qa-fuzzer/                     # AFL++ edge bitmap, RedQueen I2S, Grammar/TLV, UCB1, Concolic & ddmin (33)
│       └── universal-decompiler/          # WASM/StackBC/RegBC -> UniIR -> CHK Dom -> SSA -> MBA -> Rust/C (31)
└── go/                                    # `hyperion-ctl` (zero-dep Go 1.24 control plane)
    ├── go.mod                             # Zero external dependencies
    ├── cmd/hyperion-ctl/                  # CLI (`showcase`, `serve`, `verify`, `version`) + 6 live E2E tests
    └── internal/
        ├── client/                        # HTTP/JSON + SSE client & managed Rust EngineProcess supervisor
        ├── orchestrator/                  # Showcase coordinator & 8-worker concurrent Go->Rust stress engine
        ├── report/                        # ASCII, Markdown, JSON & standalone dark-ops HTML reports
        └── webui/                         # Embedded 3-tab SVG Fuzzing/Decompiler/CFG Studio & SSE proxy
```

---

## License

**Proprietary Source-Available License — Strict Security & Evaluation Only (All Rights Reserved).** Copyright (c) 2026 **LIMITLESS (Barbu Mario-Mihael)**. Strictly for authorized technical/security evaluation; modification, redistribution, commercial use, or resale without prior explicit written consent of the author is prohibited. See [LICENSE](LICENSE).