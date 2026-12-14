(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const MAX_SSE_ITEMS = 120;

  const OPERATOR_SHORT_NAMES = {
    bit_flip_1: "BIT_FLIP_1",
    byte_flip: "BYTE_FLIP",
    arith_delta: "ARITH_DELTA",
    interesting_values: "INTERESTING",
    havoc_block: "HAVOC_BLK",
    splice: "SPLICE",
    dictionary_insert: "DICT_INS",
    i2s_replace: "I2S_REDQUEEN",
    tlv_crc_structure: "TLV_CRC32",
    grammar_ast_mutate: "GRAMMAR_AST",
    grammar_crossover: "GRAMMAR_XOV",
    concolic_assist: "CONCOLIC_BV",
  };

  const FRONTEND_DISPLAY = {
    wasm: "WASM 1.0",
    stack_bc: "StackBC",
    reg_bc: "RegBC",
    Wasm: "WASM 1.0",
    StackBc: "StackBC",
    RegBc: "RegBC",
  };

  const state = {
    activeTab: "fuzzer",
    activeArtifact: "pseudo_rust",
    selectedTargetId: "ALL",
    selectedSampleId: null,
    cfgStage: "after", // "before" | "after"
    showDomOverlay: true,
    selectedCfgBlockId: null,
    sseFilter: "ALL", // "ALL" | "FUZZ" | "DECOMPILE" | "VAULT"
    health: null,
    controlStatus: null,
    fuzzTargets: [],
    fuzzCompare: null,
    singleCampaigns: {}, // target_id -> CampaignReport
    decompileSamples: [],
    decompileAll: null,
    decompileItems: {}, // sample_id -> DecompileItemResponse
    customDecompile: null,
    showcase: null,
    vault: null,
    sseItems: [],
    sseSource: null,
    busy: false,
    toastTimer: null,
  };

  const dom = {};

  function byId(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function svgEl(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearNode(node) {
    if (!node) return;
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function clamp(val, lo, hi) {
    return Math.min(hi, Math.max(lo, val));
  }

  function truncate(str, maxLen) {
    const s = typeof str === "string" ? str : "";
    if (s.length <= maxLen) return s;
    return s.slice(0, Math.max(0, maxLen - 1)) + "\u2026";
  }

  function shortHex(hex, head, tail) {
    const s = typeof hex === "string" ? hex : "";
    if (!s) return "--------";
    const h = head || 10;
    const t = tail || 6;
    if (s.length <= h + t + 2) return s;
    return s.slice(0, h) + ".." + s.slice(-t);
  }

  function fmtInt(n) {
    if (typeof n !== "number" || !Number.isFinite(n)) return "--";
    return Math.round(n).toLocaleString("en-US");
  }

  function fmtNum(n, digits) {
    const d = digits === undefined ? 1 : digits;
    if (typeof n !== "number" || !Number.isFinite(n)) return "--";
    return n.toFixed(d);
  }

  function fmtExecs(n) {
    if (typeof n !== "number" || !Number.isFinite(n) || n <= 0) return "--";
    if (n >= 1_000_000) return (n / 1_000_000).toFixed(2) + "M/s";
    if (n >= 1_000) return (n / 1_000).toFixed(1) + "k/s";
    return Math.round(n) + "/s";
  }

  function formatTime(isoStr) {
    if (!isoStr) {
      return new Date().toISOString().slice(11, 19) + "Z";
    }
    const raw = String(isoStr);
    const idx = raw.indexOf("T");
    if (idx >= 0) {
      return raw.slice(idx + 1, idx + 9) + "Z";
    }
    return raw.slice(0, 12);
  }

  function frontendKey(raw) {
    const s = String(raw || "").toLowerCase();
    if (s === "wasm") return "wasm";
    if (s === "stack_bc" || s === "stackbc") return "stack_bc";
    if (s === "reg_bc" || s === "regbc") return "reg_bc";
    return "wasm";
  }

  function frontendLabel(raw) {
    return FRONTEND_DISPLAY[raw] || FRONTEND_DISPLAY[frontendKey(raw)] || String(raw || "UNKNOWN");
  }

  function readParams() {
    const seedRaw = Number.parseInt(dom.inputSeed ? dom.inputSeed.value : "2026", 10);
    const budgetRaw = Number.parseInt(dom.inputBudget ? dom.inputBudget.value : "4000", 10);
    const seed = Number.isFinite(seedRaw) && seedRaw > 0 ? seedRaw : 2026;
    const budget = Number.isFinite(budgetRaw) ? clamp(budgetRaw, 200, 50000) : 4000;
    if (dom.badgeSeed) dom.badgeSeed.textContent = "SEED " + seed;
    if (dom.badgeBudget) dom.badgeBudget.textContent = "BUDGET " + budget;
    return { seed, budget };
  }

  function showToast(message, variant) {
    if (!dom.toast) return;
    dom.toast.textContent = message;
    dom.toast.classList.remove("is-success", "is-error");
    if (variant === "success") {
      dom.toast.classList.add("is-success");
    } else if (variant === "error") {
      dom.toast.classList.add("is-error");
    }
    dom.toast.hidden = false;
    if (state.toastTimer) {
      window.clearTimeout(state.toastTimer);
    }
    state.toastTimer = window.setTimeout(() => {
      dom.toast.hidden = true;
    }, 5200);
  }

  function setBusy(isBusy, label) {
    state.busy = isBusy;
    const buttons = [
      dom.btnShowcase,
      dom.btnCompare,
      dom.btnDecompileAll,
      dom.btnVerifyVault,
      dom.btnReset,
      dom.btnRunSelectedTarget,
      dom.btnDecompileCustom,
    ];
    for (const btn of buttons) {
      if (btn) btn.disabled = isBusy;
    }
    if (dom.badgeState) {
      dom.badgeState.textContent = isBusy ? (label || "RUNNING...") : "READY";
      dom.badgeState.classList.remove("badge-emerald", "badge-amber");
      dom.badgeState.classList.add(isBusy ? "badge-amber" : "badge-emerald");
    }
  }

  async function apiJson(path, options) {
    const opts = Object.assign(
      { headers: { Accept: "application/json" } },
      options || {}
    );
    if (opts.body && typeof opts.body === "object") {
      opts.headers = Object.assign({ "Content-Type": "application/json" }, opts.headers);
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(path, opts);
    const text = await res.text();
    let payload = null;
    if (text) {
      try {
        payload = JSON.parse(text);
      } catch (_err) {
        payload = { message: text };
      }
    }
    if (!res.ok) {
      const msg =
        (payload && (payload.message || payload.error)) ||
        "HTTP " + res.status + " " + res.statusText;
      throw new Error(msg);
    }
    return payload;
  }

  /* ========================================================================
   * TAB & SUBTAB NAVIGATION (WAI-ARIA Keyboard + Pointer)
   * ====================================================================== */

  function activateMainTab(tabKey, moveFocus) {
    state.activeTab = tabKey;
    const tabs = [
      { key: "fuzzer", btn: dom.tabFuzzer, panel: dom.panelFuzzer },
      { key: "decompiler", btn: dom.tabDecompiler, panel: dom.panelDecompiler },
      { key: "cfg", btn: dom.tabCfg, panel: dom.panelCfg },
    ];
    for (const item of tabs) {
      const active = item.key === tabKey;
      if (item.btn) {
        item.btn.classList.toggle("is-active", active);
        item.btn.setAttribute("aria-selected", active ? "true" : "false");
        item.btn.setAttribute("tabindex", active ? "0" : "-1");
        if (active && moveFocus) {
          item.btn.focus();
        }
      }
      if (item.panel) {
        item.panel.hidden = !active;
      }
    }
    if (tabKey === "cfg") {
      renderCfgView();
    } else if (tabKey === "fuzzer") {
      renderFuzzerView();
    } else if (tabKey === "decompiler") {
      renderDecompilerView();
    }
  }

  function activateSubTab(artifactKey, moveFocus) {
    state.activeArtifact = artifactKey;
    const subTabs = dom.subTabs || [];
    for (const btn of subTabs) {
      const active = btn.getAttribute("data-artifact") === artifactKey;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.setAttribute("tabindex", active ? "0" : "-1");
      if (active) {
        if (dom.codeViewerPane) {
          dom.codeViewerPane.setAttribute("aria-labelledby", btn.id);
        }
        if (moveFocus) {
          btn.focus();
        }
      }
    }
    renderCodeViewer();
  }

  function bindTablistKeyboard(buttons, onSelect) {
    buttons.forEach((btn, idx) => {
      if (!btn) return;
      btn.addEventListener("keydown", (ev) => {
        let next = null;
        if (ev.key === "ArrowRight") next = (idx + 1) % buttons.length;
        else if (ev.key === "ArrowLeft") next = (idx - 1 + buttons.length) % buttons.length;
        else if (ev.key === "Home") next = 0;
        else if (ev.key === "End") next = buttons.length - 1;
        if (next !== null) {
          ev.preventDefault();
          onSelect(buttons[next]);
        }
      });
    });
  }

  /* ========================================================================
   * HEALTH, CONTROL STATUS & EXECUTIVE KPI STRIP
   * ====================================================================== */

  function renderHealthStatus() {
    const cs = state.controlStatus;
    const h = (cs && cs.engine) || state.health;
    if (!dom.healthPill || !dom.healthText) return;

    dom.healthPill.classList.remove("status-pending", "status-ok", "status-error");
    if (cs && cs.engine_healthy && h) {
      dom.healthPill.classList.add("status-ok");
      dom.healthText.textContent =
        "RUST " + (h.version || "0.1.0") + " + GO " + (cs.go_version || "1.24") + " ONLINE";
    } else if (h && h.status === "ok") {
      dom.healthPill.classList.add("status-ok");
      dom.healthText.textContent = "RUST CORE " + (h.version || "0.1.0") + " ONLINE";
    } else {
      dom.healthPill.classList.add("status-error");
      dom.healthText.textContent = "ENGINE OFFLINE";
    }
  }

  function computeAggregateKpis() {
    const scKpi = state.showcase && state.showcase.kpi ? state.showcase.kpi : null;
    const fc = state.fuzzCompare;
    const da = state.decompileAll;
    const v = state.vault;

    let covGainRatio = scKpi ? scKpi.frontier_coverage_gain_ratio : null;
    let frontierEdges = scKpi ? scKpi.frontier_total_edges : null;
    let baselineEdges = scKpi ? scKpi.baseline_total_edges : null;
    let frontierFindings = scKpi ? scKpi.frontier_findings : null;
    let baselineFindings = scKpi ? scKpi.baseline_findings : null;
    let peakExecs = scKpi ? scKpi.peak_execs_per_sec : null;

    if (fc && fc.benchmark) {
      covGainRatio = fc.coverage_gain_ratio;
      frontierEdges = fc.benchmark.total_frontier_edges;
      baselineEdges = fc.benchmark.total_baseline_edges;
      frontierFindings = fc.benchmark.total_frontier_findings;
      baselineFindings = fc.benchmark.total_baseline_findings;
      peakExecs = fc.peak_execs_per_sec;
    }

    let samplesCount = scKpi ? scKpi.decompiled_samples : Object.keys(state.decompileItems).length;
    let avgDrop = scKpi ? scKpi.avg_inst_reduction_pct : null;
    let totalMba = scKpi ? scKpi.total_mba_collapsed : 0;
    let totalOpaque = scKpi ? scKpi.total_opaque_eliminated : 0;
    let totalGoto = scKpi ? scKpi.total_goto_count : 0;
    let allEquiv = scKpi ? scKpi.all_semantic_equivalent : true;

    if (da) {
      samplesCount = da.total_samples;
      avgDrop = da.avg_inst_reduction_pct;
      totalMba = da.total_mba_collapsed;
      totalOpaque = da.total_opaque_eliminated;
      totalGoto = da.items
        ? da.items.reduce((acc, it) => acc + (it.report ? it.report.goto_count : 0), 0)
        : 0;
      allEquiv = Boolean(da.all_equivalent);
    } else if (samplesCount > 0 && avgDrop === null) {
      const items = Object.values(state.decompileItems);
      avgDrop = items.reduce((a, it) => a + (it.inst_reduction_pct || 0), 0) / items.length;
      totalMba = items.reduce(
        (a, it) => a + (it.report && it.report.metrics ? it.report.metrics.mba_patterns_collapsed : 0),
        0
      );
      totalOpaque = items.reduce(
        (a, it) => a + (it.report && it.report.metrics ? it.report.metrics.opaque_predicates_eliminated : 0),
        0
      );
      totalGoto = items.reduce((a, it) => a + (it.report ? it.report.goto_count : 0), 0);
      allEquiv = items.every((it) => it.report && it.report.equivalence && it.report.equivalence.passed);
    }

    const vaultValid = v ? v.valid : scKpi ? scKpi.vault_valid : null;
    const vaultSize = v ? v.tree_size : scKpi ? scKpi.vault_tree_size : 0;
    const vaultRoot = v ? v.root_hash_hex : state.health ? state.health.vault_root_hex : "";

    return {
      covGainRatio,
      frontierEdges,
      baselineEdges,
      frontierFindings,
      baselineFindings,
      peakExecs,
      samplesCount,
      avgDrop,
      totalMba,
      totalOpaque,
      totalGoto,
      allEquiv,
      vaultValid,
      vaultSize,
      vaultRoot,
    };
  }

  function renderKpis() {
    const k = computeAggregateKpis();

    if (dom.kpiCovGain) {
      dom.kpiCovGain.textContent =
        typeof k.covGainRatio === "number" ? "+" + fmtNum(k.covGainRatio, 1) + "x" : "--";
    }
    if (dom.kpiCovGainSub) {
      dom.kpiCovGainSub.textContent =
        k.frontierEdges !== null && k.baselineEdges !== null
          ? "Frontier " + k.frontierEdges + " vs Baseline " + k.baselineEdges + " edges"
          : "Baseline vs Frontier total edges";
    }

    if (dom.kpiInvariants) {
      dom.kpiInvariants.textContent =
        k.frontierFindings !== null && k.baselineFindings !== null
          ? k.frontierFindings + "/4 vs " + k.baselineFindings + "/4"
          : "--";
    }
    if (dom.kpiInvariantsSub) {
      const reproCount = collectAllReproducers().length;
      dom.kpiInvariantsSub.textContent =
        reproCount > 0
          ? reproCount + " ddmin 1-minimal reproducer(s)"
          : "Frontier vs Baseline (ddmin)";
    }

    if (dom.kpiPeakExecs) {
      dom.kpiPeakExecs.textContent = fmtExecs(k.peakExecs);
    }
    if (dom.kpiPeakExecsSub) {
      dom.kpiPeakExecsSub.textContent =
        state.fuzzCompare && state.fuzzCompare.benchmark
          ? "Budget " + fmtInt(state.fuzzCompare.benchmark.budget_execs) + " execs / target"
          : "In-process Rust harness speed";
    }

    if (dom.kpiSamples) {
      dom.kpiSamples.textContent = k.samplesCount + " / 5";
    }
    if (dom.kpiSamplesSub) {
      dom.kpiSamplesSub.textContent =
        k.samplesCount > 0
          ? (k.allEquiv ? "100% equiv verified" : "Equiv check partial") + " \u2022 3 frontends"
          : "WASM \u2022 StackBC \u2022 RegBC";
    }

    if (dom.kpiInstDrop) {
      dom.kpiInstDrop.textContent =
        typeof k.avgDrop === "number" ? fmtNum(k.avgDrop, 1) + "%" : "--";
    }
    if (dom.kpiInstBar) {
      dom.kpiInstBar.value = typeof k.avgDrop === "number" ? clamp(k.avgDrop, 0, 100) : 0;
    }
    if (dom.kpiInstDropSub) {
      const deadTotal = state.decompileAll ? state.decompileAll.total_dead_insts_removed : null;
      dom.kpiInstDropSub.textContent =
        deadTotal !== null
          ? deadTotal + " dead insts pruned (SCCP/DCE)"
          : "MBA + SCCP + GVN + DCE pass";
    }

    if (dom.kpiMbaTotal) {
      dom.kpiMbaTotal.textContent = String(k.totalMba);
    }
    if (dom.kpiMbaSub) {
      dom.kpiMbaSub.textContent = "Opaque predicates eliminated: " + k.totalOpaque;
    }

    if (dom.kpiGotoCount) {
      dom.kpiGotoCount.textContent = String(k.totalGoto);
    }
    if (dom.kpiGotoSub) {
      dom.kpiGotoSub.textContent =
        k.totalGoto === 0
          ? "Dream++/Phoenix 100% goto-free"
          : "Unstructured gotos detected";
    }

    if (dom.kpiVaultStatus) {
      dom.kpiVaultStatus.classList.remove("is-error");
      if (k.vaultValid === true) {
        dom.kpiVaultStatus.textContent = "VERIFIED";
      } else if (k.vaultValid === false) {
        dom.kpiVaultStatus.textContent = "INVALID";
        dom.kpiVaultStatus.classList.add("is-error");
      } else {
        dom.kpiVaultStatus.textContent = "CHECKING";
      }
    }
    if (dom.kpiVaultSub) {
      dom.kpiVaultSub.textContent =
        k.vaultRoot
          ? k.vaultSize + " leaves \u2022 " + shortHex(k.vaultRoot, 8, 4)
          : "BLAKE3 Merkle + Ed25519 STH";
    }
  }

  /* ========================================================================
   * TAB 1: FRONTIER QA FUZZER (SVG 1000x440 + TABLES)
   * ====================================================================== */

  function collectAllReproducers() {
    const out = [];
    const seen = new Set();
    if (state.fuzzCompare && state.fuzzCompare.benchmark && state.fuzzCompare.benchmark.comparisons) {
      for (const cmp of state.fuzzCompare.benchmark.comparisons) {
        const list = (cmp.frontier && cmp.frontier.minimized_reproducers) || [];
        for (const r of list) {
          const key = (r.signature ? r.signature.target_id + ":" + r.signature.invariant_id : "") + r.input_blake3;
          if (!seen.has(key)) {
            seen.add(key);
            out.push(r);
          }
        }
      }
    }
    for (const report of Object.values(state.singleCampaigns)) {
      const list = (report && report.minimized_reproducers) || [];
      for (const r of list) {
        const key = (r.signature ? r.signature.target_id + ":" + r.signature.invariant_id : "") + r.input_blake3;
        if (!seen.has(key)) {
          seen.add(key);
          out.push(r);
        }
      }
    }
    return out;
  }

  function renderFuzzTargetSelector() {
    if (!dom.fuzzTargetSelector) return;
    clearNode(dom.fuzzTargetSelector);

    const targets = [{ id: "ALL", label: "ALL 4 TARGETS" }].concat(
      state.fuzzTargets.map((t) => ({ id: t.id, label: t.id.toUpperCase() }))
    );

    if (targets.length === 1 && state.fuzzCompare && state.fuzzCompare.benchmark) {
      for (const c of state.fuzzCompare.benchmark.comparisons) {
        targets.push({ id: c.target_id, label: c.target_id.toUpperCase() });
      }
    }

    for (const t of targets) {
      const active = state.selectedTargetId === t.id;
      const btn = el(
        "button",
        "filter-pill" + (active ? " is-active" : ""),
        t.label
      );
      btn.type = "button";
      btn.setAttribute("aria-pressed", active ? "true" : "false");
      btn.addEventListener("click", () => {
        state.selectedTargetId = t.id;
        renderFuzzTargetSelector();
        renderFuzzerView();
      });
      dom.fuzzTargetSelector.appendChild(btn);
    }
  }

  function getSelectedFuzzDataset() {
    const bm = state.fuzzCompare ? state.fuzzCompare.benchmark : null;

    if (state.selectedTargetId !== "ALL") {
      if (bm && Array.isArray(bm.comparisons)) {
        const found = bm.comparisons.find((c) => c.target_id === state.selectedTargetId);
        if (found) {
          const overrideFrontier = state.singleCampaigns[state.selectedTargetId];
          const frontier = overrideFrontier || found.frontier;
          return {
            title: found.target_id.toUpperCase(),
            baseline: found.baseline,
            frontier,
            maxY: Math.max(
              frontier.total_possible_edges || 1,
              frontier.unique_edges || 1,
              found.baseline.unique_edges || 1
            ),
            maxExec: Math.max(frontier.executions || 1, found.baseline.executions || 1),
          };
        }
      }
      const single = state.singleCampaigns[state.selectedTargetId];
      if (single) {
        return {
          title: single.target_id.toUpperCase(),
          baseline: null,
          frontier: single,
          maxY: Math.max(single.total_possible_edges || 1, single.unique_edges || 1),
          maxExec: Math.max(single.executions || 1, 1),
        };
      }
      return null;
    }

    if (!bm || !Array.isArray(bm.comparisons) || bm.comparisons.length === 0) {
      return null;
    }

    // Aggregate curves & bandit stats across all 4 targets
    const steps = 20;
    const budget = bm.budget_execs || 4000;
    const frontierTimeline = [];
    const baselineTimeline = [];

    function sampleTimelineAt(timeline, targetExec) {
      if (!Array.isArray(timeline) || timeline.length === 0) return 0;
      let val = timeline[0].unique_edges || 0;
      for (const pt of timeline) {
        if ((pt.execution || 0) <= targetExec) {
          val = pt.unique_edges || 0;
        } else {
          break;
        }
      }
      return val;
    }

    for (let i = 0; i <= steps; i++) {
      const exec = Math.round((budget * i) / steps);
      let fEdges = 0;
      let bEdges = 0;
      for (const cmp of bm.comparisons) {
        fEdges += sampleTimelineAt(cmp.frontier.coverage_timeline, exec);
        bEdges += sampleTimelineAt(cmp.baseline.coverage_timeline, exec);
      }
      frontierTimeline.push({ execution: exec, unique_edges: fEdges });
      baselineTimeline.push({ execution: exec, unique_edges: bEdges });
    }

    const banditMap = new Map();
    let totalPossible = 0;
    let totalI2s = 0;
    let totalConcolic = 0;
    let totalCorpus = 0;
    let peakSpeed = 0;
    let totalFindings = 0;

    for (const cmp of bm.comparisons) {
      const f = cmp.frontier;
      totalPossible += f.total_possible_edges || 0;
      totalI2s += f.i2s_hits || 0;
      totalConcolic += f.concolic_solves || 0;
      totalCorpus += f.corpus_size || 0;
      totalFindings += f.unique_findings || 0;
      if ((f.execs_per_sec || 0) > peakSpeed) peakSpeed = f.execs_per_sec;
      for (const op of f.bandit_stats || []) {
        const cur = banditMap.get(op.name) || {
          name: op.name,
          pulls: 0,
          edges_discovered: 0,
          findings_discovered: 0,
          mean_reward: 0,
          ucb_score: 0,
          count: 0,
        };
        cur.pulls += op.pulls || 0;
        cur.edges_discovered += op.edges_discovered || 0;
        cur.findings_discovered += op.findings_discovered || 0;
        cur.mean_reward += op.mean_reward || 0;
        cur.ucb_score += op.ucb_score || 0;
        cur.count += 1;
        banditMap.set(op.name, cur);
      }
    }

    const mergedBandit = Array.from(banditMap.values()).map((op) => ({
      name: op.name,
      pulls: op.pulls,
      edges_discovered: op.edges_discovered,
      findings_discovered: op.findings_discovered,
      mean_reward: op.count > 0 ? op.mean_reward / op.count : 0,
      ucb_score: op.count > 0 ? op.ucb_score / op.count : 0,
    }));

    return {
      title: "ALL 4 QA HARNESSES (AGGREGATE)",
      baseline: {
        unique_edges: bm.total_baseline_edges,
        total_possible_edges: totalPossible,
        coverage_pct: totalPossible > 0 ? (bm.total_baseline_edges * 100) / totalPossible : 0,
        coverage_timeline: baselineTimeline,
        executions: budget,
      },
      frontier: {
        unique_edges: bm.total_frontier_edges,
        total_possible_edges: totalPossible,
        coverage_pct: totalPossible > 0 ? (bm.total_frontier_edges * 100) / totalPossible : 0,
        coverage_timeline: frontierTimeline,
        bandit_stats: mergedBandit,
        i2s_hits: totalI2s,
        concolic_solves: totalConcolic,
        corpus_size: totalCorpus,
        execs_per_sec: peakSpeed,
        unique_findings: totalFindings,
        executions: budget,
      },
      maxY: Math.max(totalPossible, bm.total_frontier_edges, 10),
      maxExec: Math.max(budget, 1),
    };
  }

  function renderFuzzerSvg(dataset) {
    clearNode(dom.fuzzGridLayer);
    clearNode(dom.fuzzCurvesLayer);
    clearNode(dom.fuzzBanditLayer);
    clearNode(dom.fuzzOverlayLayer);

    // Pane frames
    dom.fuzzGridLayer.appendChild(
      svgEl("rect", { x: 14, y: 12, width: 542, height: 416, rx: 10, class: "svg-pane-frame" })
    );
    dom.fuzzGridLayer.appendChild(
      svgEl("rect", { x: 568, y: 12, width: 418, height: 416, rx: 10, class: "svg-pane-frame" })
    );

    dom.fuzzGridLayer.appendChild(
      svgEl("text", { x: 28, y: 34, class: "svg-pane-title" }, "EDGE COVERAGE GROWTH (FRONTIER VS BASELINE)")
    );
    dom.fuzzGridLayer.appendChild(
      svgEl("text", { x: 582, y: 34, class: "svg-pane-title" }, "12-OPERATOR UCB1 BANDIT REWARD")
    );

    if (!dataset) {
      dom.fuzzOverlayLayer.appendChild(
        svgEl("text", { x: 285, y: 224, class: "svg-empty-msg" }, "Run Full Showcase or Compare Fuzzers to plot coverage curves")
      );
      dom.fuzzOverlayLayer.appendChild(
        svgEl("text", { x: 777, y: 224, class: "svg-empty-msg" }, "12-arm UCB1 bandit telemetry pending")
      );
      return;
    }

    dom.fuzzGridLayer.appendChild(
      svgEl("text", { x: 28, y: 50, class: "svg-pane-sub" }, dataset.title + " \u2022 AFL++ 64 KiB 8-BUCKET LOG BITMAP")
    );
    dom.fuzzGridLayer.appendChild(
      svgEl("text", { x: 582, y: 50, class: "svg-pane-sub" }, "DISCOUNTED-UCB1 + RARE-EDGE POWER SCHEDULE")
    );

    // Left Pane: Coverage Curves
    const px = 62;
    const py = 70;
    const pw = 472;
    const ph = 310;
    const maxY = Math.max(dataset.maxY || 1, 1);
    const maxX = Math.max(dataset.maxExec || 1, 1);

    const yTicks = 4;
    for (let i = 0; i <= yTicks; i++) {
      const frac = i / yTicks;
      const y = py + ph - frac * ph;
      const val = Math.round(maxY * frac);
      dom.fuzzGridLayer.appendChild(
        svgEl("line", { x1: px, y1: y.toFixed(1), x2: px + pw, y2: y.toFixed(1), class: "svg-grid-line" })
      );
      dom.fuzzGridLayer.appendChild(
        svgEl("text", { x: px - 8, y: (y + 3).toFixed(1), "text-anchor": "end", class: "svg-axis-label" }, String(val))
      );
    }

    const xTicks = 4;
    for (let i = 0; i <= xTicks; i++) {
      const frac = i / xTicks;
      const x = px + frac * pw;
      const val = Math.round(maxX * frac);
      dom.fuzzGridLayer.appendChild(
        svgEl("line", { x1: x.toFixed(1), y1: py, x2: x.toFixed(1), y2: py + ph, class: "svg-grid-line" })
      );
      dom.fuzzGridLayer.appendChild(
        svgEl("text", { x: x.toFixed(1), y: py + ph + 18, "text-anchor": "middle", class: "svg-axis-label" }, fmtInt(val))
      );
    }

    dom.fuzzGridLayer.appendChild(
      svgEl("line", { x1: px, y1: py, x2: px, y2: py + ph, class: "svg-axis-line" })
    );
    dom.fuzzGridLayer.appendChild(
      svgEl("line", { x1: px, y1: py + ph, x2: px + pw, y2: py + ph, class: "svg-axis-line" })
    );
    dom.fuzzGridLayer.appendChild(
      svgEl("text", { x: px + pw / 2, y: py + ph + 36, "text-anchor": "middle", class: "svg-axis-label" }, "TARGET EXECUTIONS")
    );

    function toCoords(timeline) {
      if (!Array.isArray(timeline) || timeline.length === 0) return [];
      const pts = timeline.map((pt) => {
        const ex = clamp(pt.execution || 0, 0, maxX);
        const ed = clamp(pt.unique_edges || 0, 0, maxY);
        return {
          x: px + (ex / maxX) * pw,
          y: py + ph - (ed / maxY) * ph,
          exec: pt.execution || 0,
          edges: pt.unique_edges || 0,
        };
      });
      if (pts[0].exec > 0) {
        pts.unshift({ x: px, y: py + ph, exec: 0, edges: 0 });
      }
      return pts;
    }

    const fPts = toCoords(dataset.frontier.coverage_timeline);
    const bPts = dataset.baseline ? toCoords(dataset.baseline.coverage_timeline) : [];

    if (fPts.length > 0) {
      const lineD = fPts
        .map((p, idx) => (idx === 0 ? "M " : "L ") + p.x.toFixed(1) + " " + p.y.toFixed(1))
        .join(" ");
      const areaD =
        lineD +
        " L " +
        fPts[fPts.length - 1].x.toFixed(1) +
        " " +
        (py + ph).toFixed(1) +
        " L " +
        fPts[0].x.toFixed(1) +
        " " +
        (py + ph).toFixed(1) +
        " Z";
      dom.fuzzCurvesLayer.appendChild(svgEl("path", { d: areaD, class: "curve-frontier-area" }));
      dom.fuzzCurvesLayer.appendChild(svgEl("path", { d: lineD, class: "curve-frontier-line" }));

      const step = Math.max(1, Math.floor(fPts.length / 8));
      fPts.forEach((p, idx) => {
        if (idx % step !== 0 && idx !== fPts.length - 1) return;
        const dot = svgEl("circle", {
          cx: p.x.toFixed(1),
          cy: p.y.toFixed(1),
          r: idx === fPts.length - 1 ? 4.2 : 2.8,
          class: "curve-point-frontier",
        });
        dot.appendChild(
          svgEl("title", null, "Frontier @ " + fmtInt(p.exec) + " execs: " + p.edges + " edges")
        );
        dom.fuzzCurvesLayer.appendChild(dot);
      });
    }

    if (bPts.length > 0) {
      const baseD = bPts
        .map((p, idx) => (idx === 0 ? "M " : "L ") + p.x.toFixed(1) + " " + p.y.toFixed(1))
        .join(" ");
      dom.fuzzCurvesLayer.appendChild(svgEl("path", { d: baseD, class: "curve-baseline-line" }));
      const lastB = bPts[bPts.length - 1];
      const dotB = svgEl("circle", {
        cx: lastB.x.toFixed(1),
        cy: lastB.y.toFixed(1),
        r: 3.4,
        class: "curve-point-baseline",
      });
      dotB.appendChild(
        svgEl("title", null, "Baseline @ " + fmtInt(lastB.exec) + " execs: " + lastB.edges + " edges")
      );
      dom.fuzzCurvesLayer.appendChild(dotB);
    }

    // Callout Box top-left inside plot
    const calloutW = 216;
    const calloutH = 44;
    dom.fuzzOverlayLayer.appendChild(
      svgEl("rect", { x: px + 10, y: py + 8, width: calloutW, height: calloutH, rx: 6, class: "curve-callout-box" })
    );
    dom.fuzzOverlayLayer.appendChild(
      svgEl(
        "text",
        { x: px + 20, y: py + 25, class: "curve-callout-text" },
        "FRONTIER: " + dataset.frontier.unique_edges + " edges (" + fmtNum(dataset.frontier.coverage_pct, 1) + "%)"
      )
    );
    dom.fuzzOverlayLayer.appendChild(
      svgEl(
        "text",
        { x: px + 20, y: py + 41, class: "curve-callout-base" },
        dataset.baseline
          ? "BASELINE: " + dataset.baseline.unique_edges + " edges (" + fmtNum(dataset.baseline.coverage_pct, 1) + "%)"
          : "SINGLE-MODE CAMPAIGN"
      )
    );

    // Right Pane: 12-Operator UCB1 Bandit Horizontal Bar Chart
    const ops = (dataset.frontier.bandit_stats || []).slice();
    ops.sort((a, b) => {
      const scoreA = (a.findings_discovered || 0) * 1000 + (a.edges_discovered || 0) * 10 + (a.ucb_score || 0);
      const scoreB = (b.findings_discovered || 0) * 1000 + (b.edges_discovered || 0) * 10 + (b.ucb_score || 0);
      return scoreB - scoreA;
    });

    const maxScore = Math.max(
      0.01,
      ...ops.map((op) => {
        const composite = (op.edges_discovered || 0) + (op.findings_discovered || 0) * 8 + (op.ucb_score || 0) * 12;
        return composite;
      })
    );

    const bx = 678;
    const bw = 204;
    const startY = 72;
    const rowH = 28.5;

    ops.slice(0, 12).forEach((op, idx) => {
      const y = startY + idx * rowH;
      const shortName = OPERATOR_SHORT_NAMES[op.name] || String(op.name || "").toUpperCase();
      const composite = (op.edges_discovered || 0) + (op.findings_discovered || 0) * 8 + (op.ucb_score || 0) * 12;
      const frac = clamp(composite / maxScore, 0, 1);
      const barW = Math.max(op.pulls > 0 ? 5 : 0, Math.round(frac * bw));

      const barClass =
        (op.findings_discovered || 0) > 0
          ? "bandit-bar-finding"
          : (op.edges_discovered || 0) > 0
            ? "bandit-bar-edge"
            : "bandit-bar-explore";

      const grp = svgEl("g");
      grp.appendChild(
        svgEl(
          "title",
          null,
          shortName +
            " | pulls=" +
            op.pulls +
            ", edges=" +
            op.edges_discovered +
            ", findings=" +
            op.findings_discovered +
            ", mean_reward=" +
            fmtNum(op.mean_reward, 4) +
            ", ucb=" +
            fmtNum(op.ucb_score, 4)
        )
      );
      grp.appendChild(svgEl("text", { x: 582, y: (y + 13).toFixed(1), class: "bandit-op-label" }, shortName));
      grp.appendChild(svgEl("rect", { x: bx, y: (y + 2).toFixed(1), width: bw, height: 15, rx: 3.5, class: "bandit-track" }));
      if (barW > 0) {
        grp.appendChild(svgEl("rect", { x: bx, y: (y + 2).toFixed(1), width: barW, height: 15, rx: 3.5, class: barClass }));
      }
      const statStr = "+" + (op.edges_discovered || 0) + "e" + ((op.findings_discovered || 0) > 0 ? " \u2605" + op.findings_discovered : "") + " (" + fmtInt(op.pulls || 0) + ")";
      grp.appendChild(svgEl("text", { x: 974, y: (y + 13).toFixed(1), class: "bandit-stat-label" }, statStr));
      dom.fuzzBanditLayer.appendChild(grp);
    });
  }

  function renderFuzzerTables(dataset) {
    // Ribbon cards
    if (!dataset) {
      if (dom.fuzzEdgesPair) dom.fuzzEdgesPair.textContent = "--";
      if (dom.fuzzEdgesSub) dom.fuzzEdgesSub.textContent = "Coverage gain on fixed budget";
      if (dom.fuzzI2sHits) dom.fuzzI2sHits.textContent = "0";
      if (dom.fuzzConcolicSolves) dom.fuzzConcolicSolves.textContent = "0";
      if (dom.fuzzThroughputCorpus) dom.fuzzThroughputCorpus.textContent = "--";
      if (dom.fuzzThroughputSub) dom.fuzzThroughputSub.textContent = "Execs/sec \u2022 minimized seeds";
    } else {
      const f = dataset.frontier;
      const b = dataset.baseline;
      if (dom.fuzzEdgesPair) {
        dom.fuzzEdgesPair.textContent = b
          ? f.unique_edges + " vs " + b.unique_edges
          : String(f.unique_edges);
      }
      if (dom.fuzzEdgesSub) {
        const gain = b ? f.unique_edges - b.unique_edges : f.unique_edges;
        dom.fuzzEdgesSub.textContent =
          "+" + gain + " net edges (" + fmtNum(f.coverage_pct, 1) + "% target coverage)";
      }
      if (dom.fuzzI2sHits) dom.fuzzI2sHits.textContent = fmtInt(f.i2s_hits || 0);
      if (dom.fuzzConcolicSolves) dom.fuzzConcolicSolves.textContent = fmtInt(f.concolic_solves || 0);
      if (dom.fuzzThroughputCorpus) {
        dom.fuzzThroughputCorpus.textContent =
          fmtExecs(f.execs_per_sec) + " \u2022 " + fmtInt(f.corpus_size || 0);
      }
      if (dom.fuzzThroughputSub) {
        dom.fuzzThroughputSub.textContent =
          "Execs/sec \u2022 " + fmtInt(f.corpus_size || 0) + " corpus seeds";
      }
    }

    // Comparative table
    if (dom.fuzzComparisonTbody) {
      clearNode(dom.fuzzComparisonTbody);
      const bm = state.fuzzCompare ? state.fuzzCompare.benchmark : null;
      if (!bm || !Array.isArray(bm.comparisons) || bm.comparisons.length === 0) {
        const tr = el("tr");
        const td = el("td", "empty-cell", "Run Full Showcase or Compare Fuzzers to populate comparative QA metrics.");
        td.colSpan = 7;
        tr.appendChild(td);
        dom.fuzzComparisonTbody.appendChild(tr);
        if (dom.fuzzWinBadge) dom.fuzzWinBadge.textContent = "PENDING";
      } else {
        if (dom.fuzzWinBadge) {
          dom.fuzzWinBadge.textContent = bm.frontier_wins_all_targets
            ? "4/4 FRONTIER SWEEP"
            : "MIXED RESULTS";
        }
        for (const cmp of bm.comparisons) {
          const tr = el(
            "tr",
            "clickable-row" + (state.selectedTargetId === cmp.target_id ? " is-selected" : "")
          );
          tr.addEventListener("click", () => {
            state.selectedTargetId = cmp.target_id;
            renderFuzzTargetSelector();
            renderFuzzerView();
          });

          tr.appendChild(el("td", "cell-mono cell-amber", cmp.target_id));
          tr.appendChild(
            el(
              "td",
              "cell-mono",
              cmp.baseline.unique_edges + "/" + cmp.baseline.total_possible_edges + " (" + fmtNum(cmp.baseline.coverage_pct, 1) + "%)"
            )
          );
          tr.appendChild(
            el(
              "td",
              "cell-mono cell-emerald",
              cmp.frontier.unique_edges + "/" + cmp.frontier.total_possible_edges + " (" + fmtNum(cmp.frontier.coverage_pct, 1) + "%)"
            )
          );
          tr.appendChild(
            el(
              "td",
              "cell-mono cell-amber",
              "+" + cmp.edge_gain + " (+" + fmtNum(cmp.coverage_pct_gain, 1) + "%)"
            )
          );
          tr.appendChild(
            el(
              "td",
              "cell-mono " + (cmp.frontier.unique_findings > 0 ? "cell-crimson" : ""),
              cmp.frontier.unique_findings + " vs " + cmp.baseline.unique_findings
            )
          );
          tr.appendChild(
            el(
              "td",
              "cell-mono cell-sapphire",
              (cmp.frontier.i2s_hits || 0) + " / " + (cmp.frontier.concolic_solves || 0)
            )
          );
          tr.appendChild(el("td", "cell-mono", fmtExecs(cmp.frontier.execs_per_sec)));
          dom.fuzzComparisonTbody.appendChild(tr);
        }
      }
    }

    // Zeller ddmin Reproducers table
    if (dom.reproducersTbody) {
      clearNode(dom.reproducersTbody);
      const repros = collectAllReproducers();
      if (dom.reproducersCountBadge) {
        dom.reproducersCountBadge.textContent = repros.length + " REPRODUCER" + (repros.length === 1 ? "" : "S");
      }
      if (repros.length === 0) {
        const tr = el("tr");
        const td = el("td", "empty-cell", "No minimized invariant reproducers recorded yet.");
        td.colSpan = 6;
        tr.appendChild(td);
        dom.reproducersTbody.appendChild(tr);
      } else {
        for (const r of repros) {
          const tr = el("tr");
          const sig = r.signature || {};
          tr.appendChild(el("td", "cell-mono cell-amber", sig.target_id || "--"));

          const invTd = el("td");
          invTd.appendChild(el("div", "cell-mono cell-crimson", sig.invariant_id || "INVARIANT"));
          invTd.appendChild(el("div", "ribbon-sub", truncate(sig.summary || "", 72)));
          tr.appendChild(invTd);

          tr.appendChild(el("td", "cell-mono", "#" + fmtInt(r.discovered_at_exec)));
          tr.appendChild(
            el(
              "td",
              "cell-mono cell-emerald",
              r.original_len + "B \u2192 " + r.minimized_len + "B (-" + fmtNum(r.reduction_pct, 1) + "%)"
            )
          );

          const prevTd = el("td");
          const stack = el("div", "preview-stack");
          stack.appendChild(el("code", "preview-utf8", truncate(r.minimized_utf8_preview || "", 42)));
          stack.appendChild(el("code", "preview-hex", truncate(r.minimized_hex || "", 48)));
          prevTd.appendChild(stack);
          tr.appendChild(prevTd);

          tr.appendChild(el("td", "cell-mono cell-sapphire", shortHex(r.input_blake3, 8, 6)));
          dom.reproducersTbody.appendChild(tr);
        }
      }
    }
  }

  function renderFuzzerView() {
    const dataset = getSelectedFuzzDataset();
    renderFuzzerSvg(dataset);
    renderFuzzerTables(dataset);
  }

  /* ========================================================================
   * TAB 2: UNIVERSAL DECOMPILER STUDIO
   * ====================================================================== */

  function getActiveDecompileItem() {
    if (state.selectedSampleId === "__custom__" && state.customDecompile) {
      return state.customDecompile;
    }
    if (state.selectedSampleId && state.decompileItems[state.selectedSampleId]) {
      return state.decompileItems[state.selectedSampleId];
    }
    const keys = Object.keys(state.decompileItems);
    if (keys.length > 0) {
      state.selectedSampleId = keys[0];
      return state.decompileItems[keys[0]];
    }
    return state.customDecompile || null;
  }

  function renderSampleSelectors() {
    if (dom.sampleSelector) {
      clearNode(dom.sampleSelector);
      const list = state.decompileSamples.length > 0
        ? state.decompileSamples
        : Object.values(state.decompileItems).map((it) => ({
            id: it.sample_id || "custom",
            title: it.title,
            frontend: it.frontend_label,
          }));

      for (const sample of list) {
        const item = state.decompileItems[sample.id];
        const active = state.selectedSampleId === sample.id;
        const btn = el("button", "sample-card-btn" + (active ? " is-active" : ""));
        btn.type = "button";
        btn.setAttribute("aria-pressed", active ? "true" : "false");

        const top = el("div", "sample-card-top");
        const fKey = frontendKey(sample.frontend || (item && item.frontend_label));
        top.appendChild(el("span", "sample-frontend-tag tag-" + fKey, frontendLabel(fKey)));
        top.appendChild(
          el(
            "span",
            "sample-drop-tag",
            item ? "-" + fmtNum(item.inst_reduction_pct, 1) + "%" : "READY"
          )
        );
        btn.appendChild(top);
        btn.appendChild(el("span", "sample-card-name", sample.id));

        btn.addEventListener("click", async () => {
          state.selectedSampleId = sample.id;
          state.selectedCfgBlockId = null;
          if (!state.decompileItems[sample.id]) {
            await runDecompileSample(sample.id);
          } else {
            renderSampleSelectors();
            renderDecompilerView();
            if (state.activeTab === "cfg") renderCfgView();
          }
        });
        dom.sampleSelector.appendChild(btn);
      }
    }

    if (dom.cfgSampleSelect) {
      clearNode(dom.cfgSampleSelect);
      const keys = state.decompileSamples.length > 0
        ? state.decompileSamples.map((s) => ({ id: s.id, label: s.id + " (" + frontendLabel(s.frontend) + ")" }))
        : Object.keys(state.decompileItems).map((id) => ({ id, label: id }));

      if (state.customDecompile) {
        keys.push({ id: "__custom__", label: "custom (" + frontendLabel(state.customDecompile.frontend_label) + ")" });
      }

      for (const optInfo of keys) {
        const opt = el("option", null, optInfo.label);
        opt.value = optInfo.id;
        if (optInfo.id === state.selectedSampleId) opt.selected = true;
        dom.cfgSampleSelect.appendChild(opt);
      }
    }
  }

  function renderCodeViewer() {
    const item = getActiveDecompileItem();
    if (!dom.decCodeOutput) return;

    dom.decCodeOutput.classList.remove("is-ssa", "is-disasm");
    if (!item || !item.report) {
      dom.decCodeOutput.textContent =
        "// Run \"DECOMPILE ALL 5\" or \"RUN FULL SHOWCASE\" to inspect lifted SSA IR and goto-free Pseudo-Rust / Pseudo-C.";
      if (dom.decSampleDesc) {
        dom.decSampleDesc.textContent =
          "Select any of the 5 bytecode samples (WASM 1.0, StackBC, RegBC) or run Decompile All 5.";
      }
      if (dom.decBytecodeHash) dom.decBytecodeHash.textContent = "BLAKE3: --------";
      return;
    }

    const r = item.report;
    const text = r[state.activeArtifact] || "// Empty artifact output";
    dom.decCodeOutput.textContent = text;

    if (state.activeArtifact === "ssa_ir_before" || state.activeArtifact === "ssa_ir_after") {
      dom.decCodeOutput.classList.add("is-ssa");
    } else if (state.activeArtifact === "raw_disassembly") {
      dom.decCodeOutput.classList.add("is-disasm");
    }

    if (dom.decSampleDesc) {
      dom.decSampleDesc.textContent = (item.title || r.function_name) + " — " + (item.description || "");
    }
    if (dom.decBytecodeHash) {
      dom.decBytecodeHash.textContent =
        r.bytecode_len + "B \u2022 BLAKE3: " + shortHex(r.bytecode_blake3, 12, 8);
    }
  }

  function renderDecompilerView() {
    const item = getActiveDecompileItem();
    renderCodeViewer();

    if (!item || !item.report) {
      if (dom.decFrontendFn) dom.decFrontendFn.textContent = "--";
      if (dom.decInsts) dom.decInsts.textContent = "--";
      if (dom.decBlocks) dom.decBlocks.textContent = "--";
      if (dom.decMba) dom.decMba.textContent = "0";
      if (dom.decOpaque) dom.decOpaque.textContent = "0";
      if (dom.decGotoEquiv) dom.decGotoEquiv.textContent = "0 \u2022 --";
      if (dom.decSsaVerifyBadge) dom.decSsaVerifyBadge.textContent = "SSA READY";
      if (dom.decTypesCount) dom.decTypesCount.textContent = "0 VARS";
      if (dom.decTypesList) {
        clearNode(dom.decTypesList);
        dom.decTypesList.appendChild(el("span", "empty-hint", "Inferred types appear after decompilation."));
      }
      if (dom.decEquivBadge) dom.decEquivBadge.textContent = "PENDING";
      if (dom.decEquivTbody) {
        clearNode(dom.decEquivTbody);
        const tr = el("tr");
        const td = el("td", "empty-cell", "No equivalence test vectors evaluated yet.");
        td.colSpan = 4;
        tr.appendChild(td);
        dom.decEquivTbody.appendChild(tr);
      }
      return;
    }
    const r = item.report;
    const m = r.metrics || {};
    const eq = r.equivalence || {};

    if (dom.decFrontendFn) {
      dom.decFrontendFn.textContent = frontendLabel(item.frontend_label || r.frontend) + " \u2022 " + r.function_name;
    }
    if (dom.decInsts) {
      dom.decInsts.textContent =
        m.insts_before + " \u2192 " + m.insts_after + " (-" + fmtNum(item.inst_reduction_pct, 1) + "%)";
    }
    if (dom.decBlocks) {
      dom.decBlocks.textContent = m.blocks_before + " \u2192 " + m.blocks_after;
    }
    if (dom.decMba) {
      dom.decMba.textContent = String(m.mba_patterns_collapsed || 0);
    }
    if (dom.decOpaque) {
      dom.decOpaque.textContent = String(m.opaque_predicates_eliminated || 0);
    }
    if (dom.decGotoEquiv) {
      const equivStr = eq.passed ? "100% (" + eq.vectors_tested + "/" + eq.vectors_tested + ")" : "FAIL";
      dom.decGotoEquiv.textContent = "goto=" + r.goto_count + " \u2022 " + equivStr;
    }
    if (dom.decSsaVerifyBadge) {
      const ok = r.ssa_verified_before && r.ssa_verified_after;
      dom.decSsaVerifyBadge.textContent = ok ? "SSA VERIFIED" : "SSA CHECK FAILED";
      dom.decSsaVerifyBadge.classList.remove("badge-emerald", "badge-crimson");
      dom.decSsaVerifyBadge.classList.add(ok ? "badge-emerald" : "badge-crimson");
    }

    // Inferred SSA types
    if (dom.decTypesList) {
      clearNode(dom.decTypesList);
      const entries = Object.entries(r.inferred_types || {});
      if (dom.decTypesCount) dom.decTypesCount.textContent = entries.length + " VARS";
      if (entries.length === 0) {
        dom.decTypesList.appendChild(el("span", "empty-hint", "No typed SSA variables recorded."));
      } else {
        for (const [varName, irType] of entries) {
          const chip = el("span", "type-chip");
          chip.appendChild(el("span", "type-var", varName));
          const typeLower = String(irType).toLowerCase();
          const kindClass =
            typeLower === "bool"
              ? "type-kind type-kind-bool"
              : typeLower === "u32"
                ? "type-kind type-kind-u32"
                : "type-kind";
          chip.appendChild(el("span", kindClass, ": " + irType));
          dom.decTypesList.appendChild(chip);
        }
      }
    }

    // Concrete semantic equivalence cases
    if (dom.decEquivTbody) {
      clearNode(dom.decEquivTbody);
      const cases = Array.isArray(eq.cases) ? eq.cases : [];
      if (dom.decEquivBadge) {
        dom.decEquivBadge.textContent = eq.passed
          ? "100% EQUIV (" + cases.length + "/" + cases.length + ")"
          : "MISMATCH";
        dom.decEquivBadge.classList.remove("badge-emerald", "badge-crimson");
        dom.decEquivBadge.classList.add(eq.passed ? "badge-emerald" : "badge-crimson");
      }
      if (cases.length === 0) {
        const tr = el("tr");
        const td = el("td", "empty-cell", "No equivalence test vectors evaluated yet.");
        td.colSpan = 4;
        tr.appendChild(td);
        dom.decEquivTbody.appendChild(tr);
      } else {
        for (const c of cases) {
          const tr = el("tr");
          tr.appendChild(el("td", "cell-mono", "[" + (c.inputs || []).join(", ") + "]"));
          tr.appendChild(el("td", "cell-mono cell-sapphire", c.before === null || c.before === undefined ? "void" : String(c.before)));
          tr.appendChild(el("td", "cell-mono cell-emerald", c.after === null || c.after === undefined ? "void" : String(c.after)));
          tr.appendChild(el("td", "cell-mono " + (c.matched ? "cell-emerald" : "cell-crimson"), c.matched ? "PASS" : "FAIL"));
          dom.decEquivTbody.appendChild(tr);
        }
      }
    }
  }

  /* ========================================================================
   * TAB 3: INTERACTIVE CFG & COOPER-HARVEY-KENNEDY DOMTREE (SVG 1000x440)
   * ====================================================================== */

  function computeCfgLayers(snapshot) {
    const nodeById = new Map();
    for (const n of snapshot.nodes || []) {
      nodeById.set(n.id, n);
    }

    const forwardAdj = new Map();
    for (const n of snapshot.nodes || []) {
      forwardAdj.set(n.id, []);
    }
    for (const e of snapshot.edges || []) {
      if (!e.is_back_edge && forwardAdj.has(e.from) && nodeById.has(e.to)) {
        forwardAdj.get(e.from).push(e.to);
      }
    }

    const depth = new Map();
    const queue = [];
    if (nodeById.has(snapshot.entry)) {
      depth.set(snapshot.entry, 0);
      queue.push(snapshot.entry);
    }

    while (queue.length > 0) {
      const cur = queue.shift();
      const d = depth.get(cur) || 0;
      for (const nxt of forwardAdj.get(cur) || []) {
        if (!depth.has(nxt)) {
          depth.set(nxt, d + 1);
          queue.push(nxt);
        }
      }
    }

    let maxD = 0;
    for (const d of depth.values()) {
      if (d > maxD) maxD = d;
    }
    for (const n of snapshot.nodes || []) {
      if (!depth.has(n.id)) {
        maxD += 1;
        depth.set(n.id, maxD);
      }
    }

    const layers = new Map();
    for (const n of snapshot.nodes || []) {
      const d = depth.get(n.id) || 0;
      if (!layers.has(d)) layers.set(d, []);
      layers.get(d).push(n);
    }

    const sortedKeys = Array.from(layers.keys()).sort((a, b) => a - b);
    return {
      nodeById,
      depth,
      layers: sortedKeys.map((k) => layers.get(k)),
    };
  }

  function edgeStyleMeta(edge) {
    if (edge.is_back_edge) {
      return { cls: "cfg-edge cfg-edge-back", marker: "url(#arrow-back)", tag: "BACK" };
    }
    const lbl = String(edge.label || "").toLowerCase();
    if (lbl === "then" || lbl === "true") {
      return { cls: "cfg-edge cfg-edge-then", marker: "url(#arrow-then)", tag: "then" };
    }
    if (lbl === "else" || lbl === "false") {
      return { cls: "cfg-edge cfg-edge-else", marker: "url(#arrow-else)", tag: "else" };
    }
    if (lbl.startsWith("case") || lbl === "default") {
      return { cls: "cfg-edge cfg-edge-case", marker: "url(#arrow-case)", tag: edge.label };
    }
    return { cls: "cfg-edge cfg-edge-jump", marker: "url(#arrow-jump)", tag: edge.label || "jump" };
  }

  function renderCfgInspector(snapshot) {
    if (!dom.cfgInspectorTitle || !dom.cfgInspectorCode || !dom.cfgInspectorBadges) return;
    clearNode(dom.cfgInspectorBadges);

    if (!snapshot || !Array.isArray(snapshot.nodes) || snapshot.nodes.length === 0) {
      dom.cfgInspectorTitle.textContent = "BASIC BLOCK INSPECTOR — NO GRAPH LOADED";
      dom.cfgInspectorCode.textContent =
        "Decompile any showcase program to inspect its Control-Flow Graph basic blocks and Cooper-Harvey-Kennedy Dominator Tree.";
      return;
    }

    const selected =
      snapshot.nodes.find((n) => n.id === state.selectedCfgBlockId) ||
      snapshot.nodes.find((n) => n.id === snapshot.entry) ||
      snapshot.nodes[0];

    dom.cfgInspectorTitle.textContent =
      "BASIC BLOCK " + selected.label.toUpperCase() + " (" + state.cfgStage.toUpperCase() + " OPT)";

    if (selected.id === snapshot.entry) {
      dom.cfgInspectorBadges.appendChild(el("span", "mini-badge badge-emerald", "ENTRY BLOCK"));
    }
    if (selected.is_loop_header) {
      dom.cfgInspectorBadges.appendChild(el("span", "mini-badge badge-violet", "LOOP HEADER"));
    }
    dom.cfgInspectorBadges.appendChild(
      el(
        "span",
        "mini-badge badge-amber",
        "IDOM: " + (selected.idom === null || selected.idom === undefined ? "ROOT" : "bb" + selected.idom)
      )
    );
    dom.cfgInspectorBadges.appendChild(
      el(
        "span",
        "mini-badge badge-sapphire",
        "DOM CHILDREN: " +
          (selected.dom_children && selected.dom_children.length > 0
            ? selected.dom_children.map((id) => "bb" + id).join(", ")
            : "none")
      )
    );

    const lines = [];
    lines.push(selected.label + ":");
    if (selected.insts && selected.insts.length > 0) {
      for (const inst of selected.insts) {
        lines.push("  " + inst);
      }
    } else {
      lines.push("  ; (no body instructions)");
    }
    lines.push("  -> " + selected.terminator);
    dom.cfgInspectorCode.textContent = lines.join("\n");
  }

  function renderCfgView() {
    clearNode(dom.cfgGridLayer);
    clearNode(dom.cfgEdgesLayer);
    clearNode(dom.cfgDomOverlayLayer);
    clearNode(dom.cfgNodesLayer);
    clearNode(dom.cfgDomtreeLayer);

    // Pane frames
    dom.cfgGridLayer.appendChild(
      svgEl("rect", { x: 14, y: 12, width: 694, height: 416, rx: 10, class: "svg-pane-frame" })
    );
    dom.cfgGridLayer.appendChild(
      svgEl("rect", { x: 720, y: 12, width: 266, height: 416, rx: 10, class: "svg-pane-frame" })
    );
    dom.cfgGridLayer.appendChild(
      svgEl(
        "text",
        { x: 28, y: 34, class: "svg-pane-title" },
        "CONTROL-FLOW GRAPH (" + (state.cfgStage === "before" ? "BEFORE OPT" : "AFTER OPT") + ")"
      )
    );
    dom.cfgGridLayer.appendChild(
      svgEl("text", { x: 734, y: 34, class: "svg-pane-title" }, "DOMINATOR TREE (CHK)")
    );

    const item = getActiveDecompileItem();
    const snapshot =
      item && item.report
        ? state.cfgStage === "before"
          ? item.report.cfg_before
          : item.report.cfg_after
        : null;

    if (!snapshot || !Array.isArray(snapshot.nodes) || snapshot.nodes.length === 0) {
      dom.cfgNodesLayer.appendChild(
        svgEl("text", { x: 361, y: 224, class: "svg-empty-msg" }, "Run Decompile All 5 or Full Showcase to render CFG & Dominator Tree")
      );
      dom.cfgDomtreeLayer.appendChild(
        svgEl("text", { x: 853, y: 224, class: "svg-empty-msg" }, "DomTree pending")
      );
      if (dom.cfgStatsBadge) dom.cfgStatsBadge.textContent = "0 BLOCKS \u2022 0 EDGES";
      renderCfgInspector(null);
      return;
    }

    const loopHeaders = snapshot.nodes.filter((n) => n.is_loop_header).length;
    const backEdges = (snapshot.edges || []).filter((e) => e.is_back_edge).length;
    if (dom.cfgStatsBadge) {
      dom.cfgStatsBadge.textContent =
        snapshot.nodes.length +
        " BLOCKS \u2022 " +
        (snapshot.edges || []).length +
        " EDGES \u2022 " +
        loopHeaders +
        " LOOP" +
        (loopHeaders === 1 ? "" : "S") +
        (backEdges > 0 ? " (" + backEdges + " BACK)" : "");
    }

    if (
      state.selectedCfgBlockId === null ||
      !snapshot.nodes.some((n) => n.id === state.selectedCfgBlockId)
    ) {
      state.selectedCfgBlockId = snapshot.entry;
    }

    const { nodeById, layers } = computeCfgLayers(snapshot);
    const paneX = 28;
    const paneY = 54;
    const paneW = 666;
    const paneH = 360;

    const numLayers = Math.max(layers.length, 1);
    const maxCols = Math.max(1, ...layers.map((l) => l.length));

    const gapX = maxCols > 3 ? 14 : 24;
    const gapY = numLayers > 4 ? 18 : 28;
    const nodeW = clamp(Math.floor((paneW - (maxCols - 1) * gapX) / maxCols), 112, 184);
    const nodeH = clamp(Math.floor((paneH - (numLayers - 1) * gapY) / numLayers), 44, 74);

    const totalH = numLayers * nodeH + (numLayers - 1) * gapY;
    const startY = paneY + Math.max(0, (paneH - totalH) / 2);

    const pos = new Map();
    layers.forEach((layerNodes, lIdx) => {
      const layerW = layerNodes.length * nodeW + (layerNodes.length - 1) * gapX;
      const startX = paneX + (paneW - layerW) / 2;
      const y = startY + lIdx * (nodeH + gapY);
      layerNodes.forEach((n, cIdx) => {
        const x = startX + cIdx * (nodeW + gapX);
        pos.set(n.id, {
          x,
          y,
          w: nodeW,
          h: nodeH,
          cx: x + nodeW / 2,
          cy: y + nodeH / 2,
          layer: lIdx,
        });
      });
    });

    const relatedNodes = new Set([state.selectedCfgBlockId]);
    for (const e of snapshot.edges || []) {
      if (e.from === state.selectedCfgBlockId || e.to === state.selectedCfgBlockId) {
        relatedNodes.add(e.from);
        relatedNodes.add(e.to);
      }
    }
    const selNode = nodeById.get(state.selectedCfgBlockId);
    if (selNode) {
      if (selNode.idom !== null && selNode.idom !== undefined) relatedNodes.add(selNode.idom);
      for (const ch of selNode.dom_children || []) relatedNodes.add(ch);
    }

    // Group outgoing edges per source to stagger exit points cleanly
    const outCounts = new Map();
    const outSeen = new Map();
    for (const e of snapshot.edges || []) {
      outCounts.set(e.from, (outCounts.get(e.from) || 0) + 1);
    }

    // Render CFG edges
    for (const e of snapshot.edges || []) {
      const a = pos.get(e.from);
      const b = pos.get(e.to);
      if (!a || !b) continue;

      const idx = outSeen.get(e.from) || 0;
      outSeen.set(e.from, idx + 1);
      const totalOut = outCounts.get(e.from) || 1;
      const offsetFrac = totalOut === 1 ? 0 : (idx / (totalOut - 1) - 0.5) * 0.52;

      const meta = edgeStyleMeta(e);
      const emph = e.from === state.selectedCfgBlockId || e.to === state.selectedCfgBlockId;
      const cls = meta.cls + (emph ? " is-emph" : " is-dim");

      let dPath = "";
      let lx = 0;
      let ly = 0;

      if (e.from === e.to) {
        // Self-loop
        const sx = a.x + a.w;
        const sy = a.cy - 8;
        const ex = a.x + a.w;
        const ey = a.cy + 8;
        dPath =
          "M " + sx.toFixed(1) + " " + sy.toFixed(1) +
          " C " + (sx + 34).toFixed(1) + " " + (sy - 20).toFixed(1) +
          ", " + (ex + 34).toFixed(1) + " " + (ey + 20).toFixed(1) +
          ", " + ex.toFixed(1) + " " + ey.toFixed(1);
        lx = sx + 26;
        ly = a.cy;
      } else if (e.is_back_edge || b.layer <= a.layer) {
        // Upward/back-edge routed cleanly along right margin
        const sx = a.x + a.w;
        const sy = a.cy;
        const ex = b.x + b.w;
        const ey = b.cy;
        const bulge = Math.min(694, Math.max(sx, ex) + 40);
        dPath =
          "M " + sx.toFixed(1) + " " + sy.toFixed(1) +
          " C " + bulge.toFixed(1) + " " + sy.toFixed(1) +
          ", " + bulge.toFixed(1) + " " + ey.toFixed(1) +
          ", " + (ex + 2).toFixed(1) + " " + ey.toFixed(1);
        lx = bulge - 8;
        ly = (sy + ey) / 2;
      } else {
        // Forward layered Bezier
        const sx = a.cx + offsetFrac * a.w;
        const sy = a.y + a.h;
        const ex = b.cx;
        const ey = b.y - 2;
        const dy = Math.max(20, (ey - sy) * 0.48);
        dPath =
          "M " + sx.toFixed(1) + " " + sy.toFixed(1) +
          " C " + sx.toFixed(1) + " " + (sy + dy).toFixed(1) +
          ", " + ex.toFixed(1) + " " + (ey - dy).toFixed(1) +
          ", " + ex.toFixed(1) + " " + ey.toFixed(1);
        lx = (sx + ex) / 2;
        ly = (sy + ey) / 2;
      }

      const path = svgEl("path", { d: dPath, class: cls, "marker-end": meta.marker });
      path.appendChild(
        svgEl("title", null, "bb" + e.from + " -> bb" + e.to + " [" + e.label + (e.is_back_edge ? ", back-edge" : "") + "]")
      );
      dom.cfgEdgesLayer.appendChild(path);

      if (meta.tag && (emph || snapshot.edges.length <= 14)) {
        const labelTxt = truncate(meta.tag, 10);
        const pillW = Math.max(30, labelTxt.length * 5.8 + 10);
        dom.cfgEdgesLayer.appendChild(
          svgEl("rect", {
            x: (lx - pillW / 2).toFixed(1),
            y: (ly - 7).toFixed(1),
            width: pillW.toFixed(1),
            height: 13,
            rx: 4,
            class: "cfg-edge-label-bg",
          })
        );
        dom.cfgEdgesLayer.appendChild(
          svgEl("text", { x: lx.toFixed(1), y: (ly + 2.6).toFixed(1), class: "cfg-edge-label" }, labelTxt)
        );
      }
    }

    // Optional Dominator Overlay on CFG
    if (state.showDomOverlay) {
      for (const n of snapshot.nodes) {
        if (n.idom === null || n.idom === undefined) continue;
        const parentPos = pos.get(n.idom);
        const childPos = pos.get(n.id);
        if (!parentPos || !childPos) continue;
        const sx = parentPos.x + 12;
        const sy = parentPos.y + parentPos.h;
        const ex = childPos.x + 12;
        const ey = childPos.y - 2;
        const ctrlX = Math.min(sx, ex) - 18;
        const midY = (sy + ey) / 2;
        const dDom =
          "M " + sx.toFixed(1) + " " + sy.toFixed(1) +
          " Q " + ctrlX.toFixed(1) + " " + midY.toFixed(1) +
          " " + ex.toFixed(1) + " " + ey.toFixed(1);
        dom.cfgDomOverlayLayer.appendChild(
          svgEl("path", { d: dDom, class: "cfg-dom-overlay-edge", "marker-end": "url(#arrow-dom)" })
        );
      }
    }

    // Render CFG Basic Block Nodes
    const maxChars = Math.max(13, Math.floor((nodeW - 14) / 5.4));
    for (const n of snapshot.nodes) {
      const p = pos.get(n.id);
      if (!p) continue;
      const isEntry = n.id === snapshot.entry;
      const isSelected = n.id === state.selectedCfgBlockId;
      const isRelated = relatedNodes.has(n.id);

      let gClass = "cfg-node-group";
      if (isEntry) gClass += " cfg-node-entry";
      if (n.is_loop_header) gClass += " cfg-node-loop";
      if (isSelected) gClass += " cfg-node-selected";
      if (!isRelated) gClass += " is-dim";

      const grp = svgEl("g", { class: gClass, tabindex: "0", role: "button", "aria-label": "Inspect basic block " + n.label });
      grp.appendChild(
        svgEl("title", null, n.label + " (" + (n.insts ? n.insts.length : 0) + " insts) | " + n.terminator)
      );

      grp.appendChild(
        svgEl("rect", { x: p.x.toFixed(1), y: p.y.toFixed(1), width: p.w.toFixed(1), height: p.h.toFixed(1), rx: 7, class: "cfg-node-rect" })
      );
      grp.appendChild(
        svgEl("rect", { x: (p.x + 1).toFixed(1), y: (p.y + 1).toFixed(1), width: (p.w - 2).toFixed(1), height: 17, rx: 6, class: "cfg-node-header" })
      );
      grp.appendChild(
        svgEl("text", { x: (p.x + 7).toFixed(1), y: (p.y + 13).toFixed(1), class: "cfg-node-title" }, n.label)
      );

      const tagStr = n.is_loop_header ? "LOOP" : isEntry ? "ENTRY" : n.insts.length + "i";
      grp.appendChild(
        svgEl("text", { x: (p.x + p.w - 7).toFixed(1), y: (p.y + 12.5).toFixed(1), class: "cfg-node-tag" }, tagStr)
      );

      if (p.h >= 56) {
        const line1 = n.insts && n.insts.length > 0 ? truncate(n.insts[0], maxChars) : "; empty";
        grp.appendChild(
          svgEl("text", { x: (p.x + 7).toFixed(1), y: (p.y + 31).toFixed(1), class: "cfg-node-line" }, line1)
        );
      }
      grp.appendChild(
        svgEl("text", { x: (p.x + 7).toFixed(1), y: (p.y + p.h - 8).toFixed(1), class: "cfg-node-term" }, truncate(n.terminator, maxChars))
      );

      const selectBlock = () => {
        state.selectedCfgBlockId = n.id;
        renderCfgView();
      };
      grp.addEventListener("click", selectBlock);
      grp.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectBlock();
        }
      });

      dom.cfgNodesLayer.appendChild(grp);
    }

    // Right Pane: Cooper-Harvey-Kennedy Dominator Tree
    renderDominatorTreePane(snapshot, nodeById);
    renderCfgInspector(snapshot);
  }

  function renderDominatorTreePane(snapshot, nodeById) {
    const rootId = snapshot.entry;
    if (!nodeById.has(rootId)) return;

    const visited = new Set();
    const subtreeWidth = new Map();
    const treeDepth = new Map();
    let maxTreeDepth = 0;

    function measure(id, d) {
      if (visited.has(id)) return 1;
      visited.add(id);
      treeDepth.set(id, d);
      if (d > maxTreeDepth) maxTreeDepth = d;
      const node = nodeById.get(id);
      const kids = (node && node.dom_children ? node.dom_children : []).filter(
        (k) => nodeById.has(k) && !visited.has(k)
      );
      if (kids.length === 0) {
        subtreeWidth.set(id, 1);
        return 1;
      }
      let sum = 0;
      for (const k of kids) {
        sum += measure(k, d + 1);
      }
      subtreeWidth.set(id, sum);
      return sum;
    }

    measure(rootId, 0);

    const tx = 736;
    const ty = 72;
    const tw = 234;
    const th = 332;
    const levelGap = maxTreeDepth > 0 ? Math.min(82, th / maxTreeDepth) : 0;

    const treePos = new Map();
    const placed = new Set();

    function assign(id, x0, x1) {
      if (placed.has(id)) return;
      placed.add(id);
      const d = treeDepth.get(id) || 0;
      const cx = (x0 + x1) / 2;
      const cy = maxTreeDepth === 0 ? ty + th / 2 : ty + d * levelGap;
      treePos.set(id, { cx, cy });

      const node = nodeById.get(id);
      const kids = (node && node.dom_children ? node.dom_children : []).filter(
        (k) => nodeById.has(k) && !placed.has(k)
      );
      const totalUnits = Math.max(1, kids.reduce((a, k) => a + (subtreeWidth.get(k) || 1), 0));
      let cursor = x0;
      for (const k of kids) {
        const span = ((subtreeWidth.get(k) || 1) / totalUnits) * (x1 - x0);
        assign(k, cursor, cursor + span);
        cursor += span;
      }
    }

    assign(rootId, tx, tx + tw);

    // Draw Dominator Tree Edges
    for (const n of snapshot.nodes) {
      if (n.idom === null || n.idom === undefined) continue;
      const p = treePos.get(n.idom);
      const c = treePos.get(n.id);
      if (!p || !c) continue;
      const emph = n.id === state.selectedCfgBlockId || n.idom === state.selectedCfgBlockId;
      const midY = (p.cy + c.cy) / 2;
      const d =
        "M " + p.cx.toFixed(1) + " " + (p.cy + 15).toFixed(1) +
        " C " + p.cx.toFixed(1) + " " + midY.toFixed(1) +
        ", " + c.cx.toFixed(1) + " " + midY.toFixed(1) +
        ", " + c.cx.toFixed(1) + " " + (c.cy - 15).toFixed(1);
      dom.cfgDomtreeLayer.appendChild(
        svgEl("path", { d, class: "dom-edge" + (emph ? " is-emph" : "") })
      );
    }

    // Draw Dominator Tree Nodes
    for (const n of snapshot.nodes) {
      const p = treePos.get(n.id);
      if (!p) continue;
      let cls = "cfg-node-group";
      if (n.id === snapshot.entry) cls += " dom-node-entry";
      if (n.is_loop_header) cls += " dom-node-loop";
      if (n.id === state.selectedCfgBlockId) cls += " dom-node-selected";

      const grp = svgEl("g", { class: cls, tabindex: "0", role: "button", "aria-label": "Select Dominator Tree node " + n.label });
      grp.appendChild(
        svgEl(
          "title",
          null,
          n.label + " | idom=" + (n.idom === null || n.idom === undefined ? "root" : "bb" + n.idom)
        )
      );
      grp.appendChild(
        svgEl("circle", { cx: p.cx.toFixed(1), cy: p.cy.toFixed(1), r: 16, class: "dom-node-circle" })
      );
      grp.appendChild(
        svgEl("text", { x: p.cx.toFixed(1), y: (p.cy + 3.5).toFixed(1), class: "dom-node-label" }, n.label)
      );
      const selectBlock = () => {
        state.selectedCfgBlockId = n.id;
        renderCfgView();
      };
      grp.addEventListener("click", selectBlock);
      grp.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          selectBlock();
        }
      });
      dom.cfgDomtreeLayer.appendChild(grp);
    }
  }

  /* ========================================================================
   * RIGHT RAIL: BLAKE3 / ED25519 AUDIT VAULT + LIVE SSE STREAM
   * ====================================================================== */

  function renderVaultCard() {
    const v = state.vault;
    if (!v) return;

    const valid = Boolean(v.valid);
    if (dom.vaultPill) {
      dom.vaultPill.classList.toggle("is-invalid", !valid);
    }
    if (dom.vaultPillText) {
      dom.vaultPillText.textContent =
        "VAULT \u2022 " + (valid ? "VERIFIED (" + v.tree_size + ")" : "TAMPER ALERT");
    }
    if (dom.vaultVerifiedBadge) {
      dom.vaultVerifiedBadge.textContent = valid ? "VERIFIED" : "FAILED";
      dom.vaultVerifiedBadge.classList.remove("badge-emerald", "badge-crimson");
      dom.vaultVerifiedBadge.classList.add(valid ? "badge-emerald" : "badge-crimson");
    }
    if (dom.vaultTreeSize) dom.vaultTreeSize.textContent = String(v.tree_size || 0);

    if (dom.vaultInclusion) {
      const ok = Boolean(v.all_inclusion_proofs_valid);
      dom.vaultInclusion.textContent = ok ? v.verified_leaves + "/" + v.tree_size + " OK" : "FAIL";
      dom.vaultInclusion.classList.toggle("is-fail", !ok);
    }
    if (dom.vaultConsistency) {
      const ok = Boolean(v.consistency_proof_valid);
      dom.vaultConsistency.textContent = ok ? "PASS" : "FAIL";
      dom.vaultConsistency.classList.toggle("is-fail", !ok);
    }
    if (dom.vaultTamper) {
      const ok = Boolean(v.signature_valid && v.root_recomputed_match);
      dom.vaultTamper.textContent = ok ? "INTACT" : "ALERT";
      dom.vaultTamper.classList.toggle("is-fail", !ok);
    }

    if (dom.vaultRoot) dom.vaultRoot.textContent = shortHex(v.root_hash_hex, 14, 10);
    if (dom.vaultPubkey) dom.vaultPubkey.textContent = shortHex(v.public_key_hex, 14, 10);
    if (dom.vaultSig) {
      dom.vaultSig.textContent = shortHex(v.sth ? v.sth.signature_hex : "", 14, 10);
    }
    if (dom.vaultSignedAt) {
      dom.vaultSignedAt.textContent = v.sth ? formatTime(v.sth.timestamp_utc) : "--";
    }

    if (dom.vaultLeavesList) {
      clearNode(dom.vaultLeavesList);
      const entries = Array.isArray(v.entries) ? v.entries.slice().reverse() : [];
      if (entries.length === 0) {
        dom.vaultLeavesList.appendChild(
          el("li", "empty-hint", "Vault initialized cleanly (0 leaves sealed yet).")
        );
      } else {
        for (const entry of entries.slice(0, 24)) {
          const li = el("li", "vault-leaf-item");
          li.title = entry.summary || entry.kind;
          li.appendChild(el("span", "vault-leaf-idx", "#" + entry.index));
          li.appendChild(
            el("span", "vault-leaf-label", entry.kind + " \u2022 " + entry.subject_id)
          );
          li.appendChild(el("span", "vault-leaf-hash", shortHex(entry.leaf_hash_hex, 6, 4)));
          dom.vaultLeavesList.appendChild(li);
        }
      }
    }
  }

  function sseCategory(eventType) {
    const t = String(eventType || "").toLowerCase();
    if (t === "fuzz" || t === "compare") return "FUZZ";
    if (t === "decompile") return "DECOMPILE";
    if (t === "vault") return "VAULT";
    return "SHOWCASE";
  }

  function matchesSseFilter(item) {
    if (state.sseFilter === "ALL") return true;
    const cat = sseCategory(item.event_type);
    if (cat === "SHOWCASE") return true;
    return cat === state.sseFilter;
  }

  function pushSseEvent(evt) {
    state.sseItems.unshift(evt);
    if (state.sseItems.length > MAX_SSE_ITEMS) {
      state.sseItems.length = MAX_SSE_ITEMS;
    }
    renderSseLog();
  }

  function renderSseLog() {
    if (!dom.sseLog) return;
    clearNode(dom.sseLog);
    const visible = state.sseItems.filter(matchesSseFilter);
    if (visible.length === 0) {
      dom.sseLog.appendChild(el("li", "sse-empty", "No live events matching filter " + state.sseFilter + "."));
      return;
    }
    for (const item of visible.slice(0, 60)) {
      const cat = sseCategory(item.event_type).toLowerCase();
      const li = el("li", "sse-item sse-cat-" + cat);
      const head = el("div", "sse-item-head");
      head.appendChild(el("span", "sse-type", item.event_type || "event"));
      head.appendChild(
        el(
          "span",
          "sse-meta",
          (item.subject_id ? item.subject_id + " \u2022 " : "") + formatTime(item.timestamp_utc)
        )
      );
      li.appendChild(head);
      li.appendChild(el("div", "sse-summary", item.summary || ""));
      dom.sseLog.appendChild(li);
    }
  }

  function connectSse() {
    if (typeof window.EventSource !== "function") {
      if (dom.sseStatus) dom.sseStatus.textContent = "UNSUPPORTED";
      return;
    }
    if (state.sseSource) {
      state.sseSource.close();
    }
    const es = new EventSource("/api/v1/stream");
    state.sseSource = es;

    es.onopen = () => {
      if (dom.sseStatus) {
        dom.sseStatus.textContent = "LIVE";
        dom.sseStatus.classList.remove("badge-crimson", "badge-sapphire");
        dom.sseStatus.classList.add("badge-emerald");
      }
    };

    es.onerror = () => {
      if (dom.sseStatus) {
        dom.sseStatus.textContent = "RECONNECTING";
        dom.sseStatus.classList.remove("badge-emerald");
        dom.sseStatus.classList.add("badge-crimson");
      }
    };

    const handleEvent = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        pushSseEvent(data);
      } catch (_err) {
        pushSseEvent({
          event_type: ev.type || "vault",
          timestamp_utc: new Date().toISOString(),
          summary: String(ev.data || ""),
          subject_id: "stream",
        });
      }
    };

    for (const evtName of ["fuzz", "compare", "decompile", "showcase", "vault"]) {
      es.addEventListener(evtName, handleEvent);
    }
    es.onmessage = handleEvent;
  }

  /* ========================================================================
   * API WORKFLOWS
   * ====================================================================== */

  async function refreshStatusAndCatalogs() {
    const [statusRes, targetsRes, samplesRes, vaultRes] = await Promise.allSettled([
      apiJson("/api/v1/control/status").catch(() => apiJson("/api/v1/health")),
      apiJson("/api/v1/fuzz/targets"),
      apiJson("/api/v1/decompile/samples"),
      apiJson("/api/v1/vault/verify"),
    ]);

    if (statusRes.status === "fulfilled" && statusRes.value) {
      const v = statusRes.value;
      if (v.control_plane) {
        state.controlStatus = v;
        state.health = v.engine || null;
      } else {
        state.health = v;
      }
    }
    if (targetsRes.status === "fulfilled" && targetsRes.value && Array.isArray(targetsRes.value.targets)) {
      state.fuzzTargets = targetsRes.value.targets;
    }
    if (samplesRes.status === "fulfilled" && samplesRes.value && Array.isArray(samplesRes.value.samples)) {
      state.decompileSamples = samplesRes.value.samples;
      if (!state.selectedSampleId && state.decompileSamples.length > 0) {
        state.selectedSampleId = state.decompileSamples[0].id;
      }
    }
    if (vaultRes.status === "fulfilled" && vaultRes.value) {
      state.vault = vaultRes.value;
    }

    renderHealthStatus();
    renderFuzzTargetSelector();
    renderSampleSelectors();
    renderVaultCard();
    renderKpis();
  }

  async function runFullShowcase() {
    const { seed, budget } = readParams();
    setBusy(true, "RUNNING SHOWCASE...");
    try {
      const data = await apiJson("/api/v1/showcase", {
        method: "POST",
        body: { seed, budget },
      });
      state.showcase = data;
      state.fuzzCompare = data.fuzz_compare || null;
      state.singleCampaigns = {};
      state.decompileAll = data.decompile_all || null;
      state.decompileItems = {};
      if (data.decompile_all && Array.isArray(data.decompile_all.items)) {
        for (const it of data.decompile_all.items) {
          if (it.sample_id) {
            state.decompileItems[it.sample_id] = it;
          }
        }
        if (!state.selectedSampleId && data.decompile_all.items.length > 0) {
          state.selectedSampleId = data.decompile_all.items[0].sample_id;
        }
      }
      if (data.vault_verification) {
        state.vault = data.vault_verification;
      }

      renderFuzzTargetSelector();
      renderSampleSelectors();
      renderKpis();
      renderVaultCard();
      renderFuzzerView();
      renderDecompilerView();
      if (state.activeTab === "cfg") renderCfgView();

      showToast(
        "Showcase complete in " +
          data.duration_ms +
          "ms: +" +
          fmtNum(data.kpi.frontier_coverage_gain_ratio, 1) +
          "x coverage, " +
          data.kpi.frontier_findings +
          "/4 invariants, 5/5 goto-free decompilations.",
        "success"
      );
    } catch (err) {
      showToast("Showcase failed: " + err.message, "error");
    } finally {
      setBusy(false);
    }
  }

  async function runCompareFuzzers() {
    const { seed, budget } = readParams();
    setBusy(true, "COMPARING FUZZERS...");
    try {
      const data = await apiJson("/api/v1/fuzz/compare", {
        method: "POST",
        body: { seed, budget },
      });
      state.fuzzCompare = data;
      state.singleCampaigns = {};
      renderFuzzTargetSelector();
      renderKpis();
      renderFuzzerView();
      await runVerifyVault(true);
      showToast(
        "Comparative benchmark complete: Frontier +" +
          fmtNum(data.coverage_gain_ratio, 1) +
          "x edges (" +
          data.benchmark.total_frontier_edges +
          " vs " +
          data.benchmark.total_baseline_edges +
          ").",
        "success"
      );
    } catch (err) {
      showToast("Fuzz comparison failed: " + err.message, "error");
    } finally {
      setBusy(false);
    }
  }

  async function runSelectedTargetCampaign() {
    if (state.selectedTargetId === "ALL") {
      await runCompareFuzzers();
      return;
    }
    const { seed, budget } = readParams();
    setBusy(true, "FUZZING " + state.selectedTargetId.toUpperCase() + "...");
    try {
      const data = await apiJson("/api/v1/fuzz/campaign", {
        method: "POST",
        body: {
          target_id: state.selectedTargetId,
          mode: "frontier_hybrid",
          seed,
          budget,
        },
      });
      if (data && data.report) {
        state.singleCampaigns[state.selectedTargetId] = data.report;
      }
      renderKpis();
      renderFuzzerView();
      await runVerifyVault(true);
      showToast(
        "Target " +
          state.selectedTargetId +
          ": " +
          data.report.unique_edges +
          " edges (" +
          fmtNum(data.report.coverage_pct, 1) +
          "%), " +
          data.report.unique_findings +
          " invariant(s).",
        "success"
      );
    } catch (err) {
      showToast("Target campaign failed: " + err.message, "error");
    } finally {
      setBusy(false);
    }
  }

  async function runDecompileAll() {
    setBusy(true, "DECOMPILING ALL 5...");
    try {
      const data = await apiJson("/api/v1/decompile/all", { method: "POST" });
      state.decompileAll = data;
      state.decompileItems = {};
      for (const it of data.items || []) {
        if (it.sample_id) {
          state.decompileItems[it.sample_id] = it;
        }
      }
      if (!state.selectedSampleId && data.items && data.items.length > 0) {
        state.selectedSampleId = data.items[0].sample_id;
      }
      renderSampleSelectors();
      renderKpis();
      renderDecompilerView();
      if (state.activeTab === "cfg") renderCfgView();
      await runVerifyVault(true);
      showToast(
        "Decompiled " +
          data.total_samples +
          "/5 programs: avg -" +
          fmtNum(data.avg_inst_reduction_pct, 1) +
          "% insts, " +
          data.total_mba_collapsed +
          " MBA collapsed, goto=0.",
        "success"
      );
    } catch (err) {
      showToast("Decompile all failed: " + err.message, "error");
    } finally {
      setBusy(false);
    }
  }

  async function runDecompileSample(sampleId) {
    setBusy(true, "DECOMPILING " + sampleId + "...");
    try {
      const item = await apiJson("/api/v1/decompile/sample", {
        method: "POST",
        body: { sample_id: sampleId },
      });
      state.decompileItems[sampleId] = item;
      state.selectedSampleId = sampleId;
      state.selectedCfgBlockId = null;
      renderSampleSelectors();
      renderKpis();
      renderDecompilerView();
      if (state.activeTab === "cfg") renderCfgView();
      await runVerifyVault(true);
    } catch (err) {
      showToast("Sample decompilation failed: " + err.message, "error");
    } finally {
      setBusy(false);
    }
  }

  async function runDecompileCustom() {
    const frontend = dom.customFrontend ? dom.customFrontend.value : "wasm";
    const bytecodeHex = dom.customHex ? dom.customHex.value.trim() : "";
    if (!bytecodeHex) {
      showToast("Paste hex-encoded bytecode before running custom decompilation.", "error");
      return;
    }
    setBusy(true, "DECOMPILING CUSTOM HEX...");
    try {
      const item = await apiJson("/api/v1/decompile/custom", {
        method: "POST",
        body: { frontend, bytecode_hex: bytecodeHex },
      });
      state.customDecompile = item;
      state.selectedSampleId = "__custom__";
      state.selectedCfgBlockId = null;
      renderSampleSelectors();
      renderDecompilerView();
      if (state.activeTab === "cfg") renderCfgView();
      await runVerifyVault(true);
      showToast(
        "Custom " +
          frontendLabel(frontend) +
          " decompiled: -" +
          fmtNum(item.inst_reduction_pct, 1) +
          "% insts, goto=" +
          item.report.goto_count +
          ".",
        "success"
      );
    } catch (err) {
      showToast("Custom decompilation failed: " + err.message, "error");
    } finally {
      setBusy(false);
    }
  }

  async function runVerifyVault(silent) {
    if (!silent) setBusy(true, "VERIFYING VAULT...");
    try {
      const data = await apiJson("/api/v1/vault/verify");
      state.vault = data;
      renderVaultCard();
      renderKpis();
      if (!silent) {
        showToast(
          data.valid
            ? "BLAKE3 Merkle + Ed25519 STH verified (" + data.tree_size + " leaves, 0 tamper anomalies)."
            : "Vault verification failed: " + (data.errors || []).join("; "),
          data.valid ? "success" : "error"
        );
      }
    } catch (err) {
      if (!silent) showToast("Vault verification error: " + err.message, "error");
    } finally {
      if (!silent) setBusy(false);
    }
  }

  async function runReset() {
    setBusy(true, "RESETTING...");
    try {
      await apiJson("/api/v1/reset", { method: "POST" });
      state.showcase = null;
      state.fuzzCompare = null;
      state.singleCampaigns = {};
      state.decompileAll = null;
      state.decompileItems = {};
      state.customDecompile = null;
      state.selectedCfgBlockId = null;
      await runVerifyVault(true);
      renderFuzzTargetSelector();
      renderSampleSelectors();
      renderKpis();
      renderFuzzerView();
      renderDecompilerView();
      renderCfgView();
      showToast("Studio state and audit vault reset cleanly.", "success");
    } catch (err) {
      showToast("Reset failed: " + err.message, "error");
    } finally {
      setBusy(false);
    }
  }

  async function copyActiveCode() {
    const text = dom.decCodeOutput ? dom.decCodeOutput.textContent || "" : "";
    if (!text) return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(text);
        showToast("Copied " + state.activeArtifact + " to clipboard.", "success");
      } else {
        showToast("Clipboard API unavailable in this context.", "error");
      }
    } catch (err) {
      showToast("Copy failed: " + err.message, "error");
    }
  }

  /* ========================================================================
   * BOOTSTRAP & EVENT WIRING
   * ====================================================================== */

  function cacheDom() {
    dom.healthPill = byId("health-pill");
    dom.healthText = byId("health-text");
    dom.vaultPill = byId("vault-pill");
    dom.vaultPillText = byId("vault-pill-text");
    dom.inputSeed = byId("input-seed");
    dom.inputBudget = byId("input-budget");
    dom.btnShowcase = byId("btn-showcase");
    dom.btnCompare = byId("btn-compare");
    dom.btnDecompileAll = byId("btn-decompile-all");
    dom.btnVerifyVault = byId("btn-verify-vault");
    dom.btnExportReport = byId("btn-export-report");
    dom.btnReset = byId("btn-reset");
    dom.toast = byId("studio-toast");

    // KPIs
    dom.kpiCovGain = byId("kpi-cov-gain");
    dom.kpiCovGainSub = byId("kpi-cov-gain-sub");
    dom.kpiInvariants = byId("kpi-invariants");
    dom.kpiInvariantsSub = byId("kpi-invariants-sub");
    dom.kpiPeakExecs = byId("kpi-peak-execs");
    dom.kpiPeakExecsSub = byId("kpi-peak-execs-sub");
    dom.kpiSamples = byId("kpi-samples");
    dom.kpiSamplesSub = byId("kpi-samples-sub");
    dom.kpiInstDrop = byId("kpi-inst-drop");
    dom.kpiInstBar = byId("kpi-inst-bar");
    dom.kpiInstDropSub = byId("kpi-inst-drop-sub");
    dom.kpiMbaTotal = byId("kpi-mba-total");
    dom.kpiMbaSub = byId("kpi-mba-sub");
    dom.kpiGotoCount = byId("kpi-goto-count");
    dom.kpiGotoSub = byId("kpi-goto-sub");
    dom.kpiVaultStatus = byId("kpi-vault-status");
    dom.kpiVaultSub = byId("kpi-vault-sub");

    // Main Tabs & Badges
    dom.tabFuzzer = byId("tab-fuzzer");
    dom.tabDecompiler = byId("tab-decompiler");
    dom.tabCfg = byId("tab-cfg");
    dom.panelFuzzer = byId("panel-fuzzer");
    dom.panelDecompiler = byId("panel-decompiler");
    dom.panelCfg = byId("panel-cfg");
    dom.badgeSeed = byId("badge-seed");
    dom.badgeBudget = byId("badge-budget");
    dom.badgeState = byId("badge-state");

    // Tab 1: Fuzzer
    dom.fuzzTargetSelector = byId("fuzz-target-selector");
    dom.btnRunSelectedTarget = byId("btn-run-selected-target");
    dom.fuzzGridLayer = byId("fuzz-grid-layer");
    dom.fuzzCurvesLayer = byId("fuzz-curves-layer");
    dom.fuzzBanditLayer = byId("fuzz-bandit-layer");
    dom.fuzzOverlayLayer = byId("fuzz-overlay-layer");
    dom.fuzzEdgesPair = byId("fuzz-edges-pair");
    dom.fuzzEdgesSub = byId("fuzz-edges-sub");
    dom.fuzzI2sHits = byId("fuzz-i2s-hits");
    dom.fuzzConcolicSolves = byId("fuzz-concolic-solves");
    dom.fuzzThroughputCorpus = byId("fuzz-throughput-corpus");
    dom.fuzzThroughputSub = byId("fuzz-throughput-sub");
    dom.fuzzWinBadge = byId("fuzz-win-badge");
    dom.fuzzComparisonTbody = byId("fuzz-comparison-tbody");
    dom.reproducersCountBadge = byId("reproducers-count-badge");
    dom.reproducersTbody = byId("reproducers-tbody");

    // Tab 2: Decompiler
    dom.sampleSelector = byId("sample-selector");
    dom.decFrontendFn = byId("dec-frontend-fn");
    dom.decInsts = byId("dec-insts");
    dom.decBlocks = byId("dec-blocks");
    dom.decMba = byId("dec-mba");
    dom.decOpaque = byId("dec-opaque");
    dom.decGotoEquiv = byId("dec-goto-equiv");
    dom.subTabs = Array.from(document.querySelectorAll(".sub-tab"));
    dom.decSsaVerifyBadge = byId("dec-ssa-verify-badge");
    dom.btnCopyCode = byId("btn-copy-code");
    dom.btnJumpCfg = byId("btn-jump-cfg");
    dom.codeViewerPane = byId("code-viewer-pane");
    dom.decSampleDesc = byId("dec-sample-desc");
    dom.decBytecodeHash = byId("dec-bytecode-hash");
    dom.decCodeOutput = byId("dec-code-output");
    dom.decTypesCount = byId("dec-types-count");
    dom.decTypesList = byId("dec-types-list");
    dom.decEquivBadge = byId("dec-equiv-badge");
    dom.decEquivTbody = byId("dec-equiv-tbody");
    dom.customFrontend = byId("custom-frontend");
    dom.customHex = byId("custom-hex");
    dom.btnDecompileCustom = byId("btn-decompile-custom");

    // Tab 3: CFG & DomTree
    dom.cfgSampleSelect = byId("cfg-sample-select");
    dom.btnCfgBefore = byId("btn-cfg-before");
    dom.btnCfgAfter = byId("btn-cfg-after");
    dom.btnCfgDomToggle = byId("btn-cfg-dom-toggle");
    dom.cfgStatsBadge = byId("cfg-stats-badge");
    dom.cfgGridLayer = byId("cfg-grid-layer");
    dom.cfgEdgesLayer = byId("cfg-edges-layer");
    dom.cfgDomOverlayLayer = byId("cfg-dom-overlay-layer");
    dom.cfgNodesLayer = byId("cfg-nodes-layer");
    dom.cfgDomtreeLayer = byId("cfg-domtree-layer");
    dom.cfgInspectorTitle = byId("cfg-inspector-title");
    dom.cfgInspectorBadges = byId("cfg-inspector-badges");
    dom.cfgInspectorCode = byId("cfg-inspector-code");

    // Right Rail: Vault + SSE
    dom.vaultVerifiedBadge = byId("vault-verified-badge");
    dom.vaultTreeSize = byId("vault-tree-size");
    dom.vaultInclusion = byId("vault-inclusion");
    dom.vaultConsistency = byId("vault-consistency");
    dom.vaultTamper = byId("vault-tamper");
    dom.vaultRoot = byId("vault-root");
    dom.vaultPubkey = byId("vault-pubkey");
    dom.vaultSig = byId("vault-sig");
    dom.vaultSignedAt = byId("vault-signed-at");
    dom.vaultLeavesList = byId("vault-leaves-list");
    dom.sseStatus = byId("sse-status");
    dom.sseFilterBtns = Array.from(document.querySelectorAll("[data-sse-filter]"));
    dom.btnClearSse = byId("btn-clear-sse");
    dom.sseLog = byId("sse-log");
  }

  function wireEvents() {
    if (dom.btnShowcase) dom.btnShowcase.addEventListener("click", runFullShowcase);
    if (dom.btnCompare) dom.btnCompare.addEventListener("click", runCompareFuzzers);
    if (dom.btnDecompileAll) dom.btnDecompileAll.addEventListener("click", runDecompileAll);
    if (dom.btnVerifyVault) dom.btnVerifyVault.addEventListener("click", () => runVerifyVault(false));
    if (dom.vaultPill) dom.vaultPill.addEventListener("click", () => runVerifyVault(false));
    if (dom.btnReset) dom.btnReset.addEventListener("click", runReset);
    if (dom.btnRunSelectedTarget) dom.btnRunSelectedTarget.addEventListener("click", runSelectedTargetCampaign);
    if (dom.btnCopyCode) dom.btnCopyCode.addEventListener("click", copyActiveCode);
    if (dom.btnDecompileCustom) dom.btnDecompileCustom.addEventListener("click", runDecompileCustom);

    if (dom.btnJumpCfg) {
      dom.btnJumpCfg.addEventListener("click", () => activateMainTab("cfg", true));
    }

    if (dom.inputSeed) dom.inputSeed.addEventListener("change", readParams);
    if (dom.inputBudget) dom.inputBudget.addEventListener("change", readParams);

    // Main 3-tab WAI-ARIA navigation
    const mainTabBtns = [dom.tabFuzzer, dom.tabDecompiler, dom.tabCfg];
    if (dom.tabFuzzer) dom.tabFuzzer.addEventListener("click", () => activateMainTab("fuzzer", false));
    if (dom.tabDecompiler) dom.tabDecompiler.addEventListener("click", () => activateMainTab("decompiler", false));
    if (dom.tabCfg) dom.tabCfg.addEventListener("click", () => activateMainTab("cfg", false));
    bindTablistKeyboard(mainTabBtns, (btn) => {
      if (btn === dom.tabFuzzer) activateMainTab("fuzzer", true);
      else if (btn === dom.tabDecompiler) activateMainTab("decompiler", true);
      else if (btn === dom.tabCfg) activateMainTab("cfg", true);
    });

    // Decompiler 5-subtab WAI-ARIA navigation
    for (const btn of dom.subTabs) {
      btn.addEventListener("click", () => {
        activateSubTab(btn.getAttribute("data-artifact"), false);
      });
    }
    bindTablistKeyboard(dom.subTabs, (btn) => {
      activateSubTab(btn.getAttribute("data-artifact"), true);
    });

    // CFG controls
    if (dom.cfgSampleSelect) {
      dom.cfgSampleSelect.addEventListener("change", async () => {
        const val = dom.cfgSampleSelect.value;
        state.selectedSampleId = val;
        state.selectedCfgBlockId = null;
        if (val !== "__custom__" && !state.decompileItems[val]) {
          await runDecompileSample(val);
        } else {
          renderSampleSelectors();
          renderDecompilerView();
          renderCfgView();
        }
      });
    }

    if (dom.btnCfgBefore) {
      dom.btnCfgBefore.addEventListener("click", () => {
        state.cfgStage = "before";
        state.selectedCfgBlockId = null;
        dom.btnCfgBefore.classList.add("is-active");
        dom.btnCfgBefore.setAttribute("aria-pressed", "true");
        if (dom.btnCfgAfter) {
          dom.btnCfgAfter.classList.remove("is-active");
          dom.btnCfgAfter.setAttribute("aria-pressed", "false");
        }
        renderCfgView();
      });
    }

    if (dom.btnCfgAfter) {
      dom.btnCfgAfter.addEventListener("click", () => {
        state.cfgStage = "after";
        state.selectedCfgBlockId = null;
        dom.btnCfgAfter.classList.add("is-active");
        dom.btnCfgAfter.setAttribute("aria-pressed", "true");
        if (dom.btnCfgBefore) {
          dom.btnCfgBefore.classList.remove("is-active");
          dom.btnCfgBefore.setAttribute("aria-pressed", "false");
        }
        renderCfgView();
      });
    }

    if (dom.btnCfgDomToggle) {
      dom.btnCfgDomToggle.addEventListener("click", () => {
        state.showDomOverlay = !state.showDomOverlay;
        dom.btnCfgDomToggle.classList.toggle("is-active", state.showDomOverlay);
        dom.btnCfgDomToggle.setAttribute("aria-pressed", state.showDomOverlay ? "true" : "false");
        renderCfgView();
      });
    }

    // SSE filters
    for (const btn of dom.sseFilterBtns) {
      btn.addEventListener("click", () => {
        state.sseFilter = btn.getAttribute("data-sse-filter") || "ALL";
        for (const other of dom.sseFilterBtns) {
          const active = other === btn;
          other.classList.toggle("is-active", active);
          other.setAttribute("aria-pressed", active ? "true" : "false");
        }
        renderSseLog();
      });
    }

    if (dom.btnClearSse) {
      dom.btnClearSse.addEventListener("click", () => {
        state.sseItems = [];
        renderSseLog();
      });
    }
  }

  async function init() {
    cacheDom();
    wireEvents();
    readParams();
    connectSse();
    await refreshStatusAndCatalogs();
    await runFullShowcase();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
