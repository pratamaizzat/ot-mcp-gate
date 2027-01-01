"use strict";

(() => {
  const DEFAULT_MCP_TOOLS = [
    "list_assets",
    "list_tags",
    "read_tag",
    "read_tags",
    "write_tag",
    "get_approval_status"
  ];

  const VIEW_IDS = ["overview", "approvals", "browser", "policy", "audit"];

  const state = {
    activeView: "overview",
    authenticated: true,
    authRequired: false,
    sseConnected: false,
    sseSource: null,
    sseReconnectTimer: null,
    sseCountdownTimer: null,
    sseRetryDelayMs: 2000,
    sseNextRetryAtMs: 0,
    operatorId: "",
    overview: null,
    pendingApprovals: [],
    resolvedApprovals: [],
    submittingIds: new Set(),
    assets: [],
    selectedAssetPath: "",
    selectedAssetTags: [],
    treeFilter: "",
    policy: null,
    policyDirty: false,
    policySaveBlocked: false,
    policyModeSubmitting: false,
    auditCategory: "ALL",
    auditQuery: "",
    auditEntries: [],
    auditChain: null,
    auditSearchTimer: null,
    readPreviewState: "idle",
    readPreviewText: "Trigger Read Preview on any allowlisted tag to execute an audited read through the gate pipeline.",
    ttlTimer: null,
    cardErrors: new Map()
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    if (!node) {
      return;
    }
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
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

  function isNonEmptyString(value) {
    return typeof value === "string" && value.trim().length > 0;
  }

  function formatUtcTimestamp(epochMs) {
    if (typeof epochMs !== "number" || !Number.isFinite(epochMs)) {
      return "-";
    }
    const iso = new Date(epochMs).toISOString();
    return iso.replace("T", " ").replace("Z", " UTC");
  }

  function formatMmSs(remainingMs) {
    const totalSecs = Math.max(0, Math.floor(remainingMs / 1000));
    const mins = Math.floor(totalSecs / 60);
    const secs = totalSecs % 60;
    return String(mins).padStart(2, "0") + ":" + String(secs).padStart(2, "0");
  }

  function formatTagValue(value, dataType) {
    if (value === null || value === undefined) {
      return "null";
    }
    if (typeof value === "object") {
      if (Object.prototype.hasOwnProperty.call(value, "value") && Object.prototype.hasOwnProperty.call(value, "type")) {
        return String(value.type) + "(" + JSON.stringify(value.value) + ")";
      }
      const keys = Object.keys(value);
      if (keys.length === 1) {
        const key = keys[0];
        return key + "(" + JSON.stringify(value[key]) + ")";
      }
      return JSON.stringify(value);
    }
    const label = dataType ? String(dataType) : typeof value;
    if (typeof value === "string") {
      return label + "(\"" + value + "\")";
    }
    return label + "(" + String(value) + ")";
  }

  function formatBounds(bounds) {
    if (!bounds || typeof bounds !== "object") {
      return "unbounded";
    }
    const parts = [];
    if (bounds.min !== undefined && bounds.min !== null) {
      parts.push("min " + String(bounds.min));
    }
    if (bounds.max !== undefined && bounds.max !== null) {
      parts.push("max " + String(bounds.max));
    }
    if (Array.isArray(bounds.allowed_values) && bounds.allowed_values.length > 0) {
      const rendered = bounds.allowed_values.map((v) => String(v)).join(", ");
      parts.push("allowed [" + rendered + "]");
    }
    if (bounds.max_string_len !== undefined && bounds.max_string_len !== null) {
      parts.push("max_len " + String(bounds.max_string_len));
    }
    return parts.length > 0 ? parts.join(" | ") : "unbounded";
  }

  function normalizeBreakerState(raw) {
    const lower = String(raw || "").toLowerCase();
    if (lower === "open") {
      return "open";
    }
    if (lower === "half_open" || lower === "halfopen") {
      return "half_open";
    }
    if (lower === "closed") {
      return "closed";
    }
    return "unknown";
  }

  function createBreakerBadge(rawState) {
    const normalized = normalizeBreakerState(rawState);
    if (normalized === "open") {
      return el("span", "breaker-badge breaker-open", "OPEN (FAST-FAIL)");
    }
    if (normalized === "half_open") {
      return el("span", "breaker-badge breaker-half-open", "HALF_OPEN (PROBE)");
    }
    if (normalized === "closed") {
      return el("span", "breaker-badge breaker-closed", "CLOSED");
    }
    return el("span", "breaker-badge breaker-neutral", "UNKNOWN");
  }

  function normalizeHealthStatus(rawStatus) {
    const lower = String(rawStatus || "").toLowerCase();
    if (lower === "healthy" || lower === "degraded" || lower === "unhealthy") {
      return lower;
    }
    return "unknown";
  }

  function createHealthBadge(rawStatus) {
    const normalized = normalizeHealthStatus(rawStatus);
    if (normalized === "healthy") {
      return el("span", "status-pill pill-safe", "HEALTHY");
    }
    if (normalized === "degraded") {
      return el("span", "status-pill pill-warn", "DEGRADED");
    }
    if (normalized === "unhealthy") {
      return el("span", "status-pill pill-danger", "UNHEALTHY");
    }
    return el("span", "status-pill pill-neutral", "UNKNOWN");
  }

  function formatLastSuccess(epochMs) {
    if (typeof epochMs === "number" && epochMs > 0) {
      return "Last OK: " + formatUtcTimestamp(epochMs);
    }
    return "Last OK: never";
  }

  function createStatePill(rawState) {
    const lower = String(rawState || "pending").toLowerCase();
    if (lower === "executed" || lower === "approved") {
      return el("span", "status-pill pill-safe", lower.toUpperCase());
    }
    if (lower === "pending") {
      return el("span", "status-pill pill-warn", "PENDING");
    }
    if (lower === "rejected" || lower === "expired" || lower === "failed" || lower === "writefailed") {
      return el("span", "status-pill pill-danger", lower.toUpperCase());
    }
    return el("span", "status-pill pill-info", String(rawState || "UNKNOWN").toUpperCase());
  }

  function shortHash(hash) {
    const str = String(hash || "");
    if (str.length <= 16) {
      return str || "-";
    }
    return str.slice(0, 10) + "..." + str.slice(-6);
  }

  function showToast(title, detail, tone) {
    const region = byId("toast-region");
    if (!region) {
      return;
    }
    const cls = tone === "safe" ? "toast-safe" : tone === "warn" ? "toast-warn" : tone === "danger" ? "toast-danger" : "";
    const toast = el("div", "toast " + cls);
    toast.appendChild(el("strong", "", title));
    if (detail) {
      toast.appendChild(el("span", "mono", detail));
    }
    region.appendChild(toast);
    while (region.children.length > 4) {
      region.removeChild(region.firstChild);
    }
    window.setTimeout(() => {
      if (toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    }, 6000);
  }

  function showRuntimeBanner(title, detail) {
    const banner = byId("banner-runtime-error");
    const titleEl = byId("runtime-error-title");
    const copyEl = byId("runtime-error-copy");
    if (!banner || !titleEl || !copyEl) {
      return;
    }
    titleEl.textContent = title;
    copyEl.textContent = detail;
    banner.classList.remove("hidden");
  }

  function hideRuntimeBanner() {
    const banner = byId("banner-runtime-error");
    if (banner) {
      banner.classList.add("hidden");
    }
  }

  function openAuthGate(errorMessage) {
    state.authenticated = false;
    state.authRequired = true;
    closeSse();
    const overlay = byId("auth-gate-overlay");
    const errEl = byId("auth-gate-error");
    const tokenInput = byId("auth-token-input");
    if (overlay) {
      overlay.classList.remove("hidden");
    }
    if (errEl) {
      if (errorMessage) {
        errEl.textContent = errorMessage;
        errEl.classList.remove("hidden");
      } else {
        errEl.textContent = "";
        errEl.classList.add("hidden");
      }
    }
    if (tokenInput) {
      tokenInput.focus();
    }
  }

  function closeAuthGate() {
    state.authenticated = true;
    state.authRequired = false;
    const overlay = byId("auth-gate-overlay");
    const errEl = byId("auth-gate-error");
    const tokenInput = byId("auth-token-input");
    if (overlay) {
      overlay.classList.add("hidden");
    }
    if (errEl) {
      errEl.textContent = "";
      errEl.classList.add("hidden");
    }
    if (tokenInput) {
      tokenInput.value = "";
    }
  }

  async function apiFetch(path, options) {
    const opts = options || {};
    const method = opts.method || "GET";
    const headers = new Headers(opts.headers || {});
    const fetchOpts = {
      method: method,
      credentials: "same-origin",
      headers: headers
    };
    if (opts.body !== undefined) {
      headers.set("Content-Type", "application/json");
      fetchOpts.body = JSON.stringify(opts.body);
    }

    let response;
    try {
      response = await window.fetch(path, fetchOpts);
    } catch (networkErr) {
      const msg = networkErr && networkErr.message ? networkErr.message : "network error";
      showRuntimeBanner("NETWORK ERROR", "Unable to reach " + path + ": " + msg);
      return { ok: false, status: 0, data: { code: "network_error", error: msg } };
    }

    let data = null;
    const rawText = await response.text();
    if (rawText && rawText.trim().length > 0) {
      try {
        data = JSON.parse(rawText);
      } catch (_parseErr) {
        data = { code: "invalid_json", error: rawText.slice(0, 240) };
      }
    } else {
      data = {};
    }

    if (response.status === 401 && !opts.skipAuthGate) {
      openAuthGate(data && data.error ? data.error : "Authentication required to access this operator endpoint.");
    } else if (response.status === 403) {
      const code = data && data.code ? String(data.code) : "forbidden";
      const errMsg = data && data.error ? String(data.error) : "Request rejected by Host/Origin/CSRF or policy guard.";
      if (code.toLowerCase().includes("policy")) {
        showToast("403 POLICY DENIED", errMsg, "danger");
      } else {
        showRuntimeBanner("403 FORBIDDEN — SECURITY GUARD REJECTED REQUEST", code + ": " + errMsg);
        showToast("403 FORBIDDEN", errMsg, "danger");
      }
    } else if (response.status === 404 && !opts.silent404) {
      const errMsg = data && data.error ? String(data.error) : "Requested resource not found.";
      showToast("404 NOT FOUND", errMsg, "warn");
    }

    return { ok: response.ok, status: response.status, data: data };
  }

  function syncOperatorId(value, sourceId) {
    state.operatorId = value;
    const ids = ["hitl-operator-id", "policy-operator-id"];
    ids.forEach((id) => {
      if (id === sourceId) {
        return;
      }
      const input = byId(id);
      if (input && input.value !== value) {
        input.value = value;
      }
    });
    if (isNonEmptyString(value)) {
      clearOperatorError("hitl");
      clearOperatorError("policy");
    }
  }

  function setOperatorError(scope, message) {
    const inputId = scope === "hitl" ? "hitl-operator-id" : "policy-operator-id";
    const errId = scope === "hitl" ? "hitl-operator-error" : "policy-operator-error";
    const input = byId(inputId);
    const errEl = byId(errId);
    if (input) {
      input.classList.add("input-error");
      input.focus();
    }
    if (errEl) {
      errEl.textContent = message || "operator_id must be non-empty and non-whitespace";
      errEl.classList.remove("hidden");
    }
  }

  function clearOperatorError(scope) {
    const inputId = scope === "hitl" ? "hitl-operator-id" : "policy-operator-id";
    const errId = scope === "hitl" ? "hitl-operator-error" : "policy-operator-error";
    const input = byId(inputId);
    const errEl = byId(errId);
    if (input) {
      input.classList.remove("input-error");
    }
    if (errEl) {
      errEl.classList.add("hidden");
    }
  }

  function requireOperatorId(scope) {
    const inputId = scope === "hitl" ? "hitl-operator-id" : "policy-operator-id";
    const input = byId(inputId);
    const raw = input ? input.value : state.operatorId;
    const trimmed = String(raw || "").trim();
    if (!trimmed) {
      setOperatorError(scope, "operator_id must be non-empty and non-whitespace");
      return null;
    }
    clearOperatorError(scope);
    syncOperatorId(trimmed, inputId);
    return trimmed;
  }

  function updateGlobalChrome() {
    const ov = state.overview;
    const mode = ov && ov.mode ? ov.mode : state.policy && state.policy.mode ? state.policy.mode : "read_only";
    const versionChip = byId("ui-version-chip");
    const bindSummary = byId("ui-bind-summary");
    const pillMode = byId("pill-mode");
    const pillSse = byId("pill-sse");
    const pillAuth = byId("pill-auth");
    const navCount = byId("nav-hitl-count");
    const bannerSse = byId("banner-sse-offline");

    if (versionChip && ov && ov.version) {
      versionChip.textContent = "v" + String(ov.version).replace(/^v/, "");
    }
    if (bindSummary && ov) {
      const uiBind = ov.ui_bind || "127.0.0.1:8787";
      const mcpBind = ov.mcp_bind || "127.0.0.1:8788";
      bindSummary.textContent = "UI " + uiBind + " | MCP " + mcpBind;
    }

    if (pillMode) {
      if (mode === "hitl_writes") {
        pillMode.className = "status-pill pill-warn";
        pillMode.textContent = "MODE: HITL_WRITES";
      } else {
        pillMode.className = "status-pill pill-safe";
        pillMode.textContent = "MODE: READ_ONLY";
      }
    }

    if (pillSse) {
      if (state.sseConnected) {
        pillSse.className = "status-pill pill-safe";
        pillSse.textContent = "SSE: LIVE";
      } else {
        pillSse.className = "status-pill pill-danger";
        pillSse.textContent = "SSE: DISCONNECTED";
      }
    }

    if (bannerSse) {
      if (state.sseConnected || state.authRequired) {
        bannerSse.classList.add("hidden");
      } else {
        bannerSse.classList.remove("hidden");
      }
    }

    if (pillAuth && ov) {
      if (ov.auth_mode === "token_verified") {
        pillAuth.className = "status-pill pill-safe";
        pillAuth.textContent = "AUTH: TOKEN VERIFIED";
      } else {
        pillAuth.className = "status-pill pill-info";
        pillAuth.textContent = "AUTH: LOOPBACK 127.0.0.1";
      }
    }

    const pendingCount = state.pendingApprovals.length > 0
      ? state.pendingApprovals.length
      : ov && typeof ov.pending_hitl_count === "number"
        ? ov.pending_hitl_count
        : 0;
    if (navCount) {
      navCount.textContent = "(" + String(pendingCount) + ")";
    }

    updateAuditChainChrome();
  }

  function updateAuditChainChrome() {
    const chain = state.auditChain || (state.overview ? state.overview.audit_chain : null);
    const card = byId("gate-integrity-card");
    const chainLabel = byId("integrity-chain-label");
    const seqLabel = byId("integrity-seq-label");
    const policyLabel = byId("integrity-policy-label");
    const tamperBanner = byId("banner-audit-tamper");
    const tamperCopy = byId("audit-tamper-copy");
    const auditPill = byId("audit-chain-pill");

    const policyPath = (state.overview && state.overview.policy_path) || (state.policy && state.policy.policy_path) || "policy.yaml";
    if (policyLabel) {
      policyLabel.textContent = "Policy: " + policyPath;
    }

    if (!chain) {
      return;
    }

    const verified = chain.verified !== false;
    const lastSeq = typeof chain.last_seq === "number" ? chain.last_seq : 0;
    const failingSeq = chain.failing_seq !== undefined && chain.failing_seq !== null ? chain.failing_seq : null;
    const failingLine = chain.failing_line !== undefined && chain.failing_line !== null ? chain.failing_line : null;

    if (seqLabel) {
      seqLabel.textContent = "seq #" + String(lastSeq) + " \u00b7 fsync: ON";
    }

    if (verified) {
      if (card) {
        card.className = "gate-integrity-card integrity-safe";
      }
      if (chainLabel) {
        chainLabel.textContent = "Chain: VERIFIED (SHA-256)";
      }
      if (tamperBanner) {
        tamperBanner.classList.add("hidden");
      }
      if (auditPill) {
        auditPill.className = "status-pill pill-safe";
        auditPill.textContent = "CHAIN VERIFIED \u00b7 seq #" + String(lastSeq) + " \u00b7 " + shortHash(chain.last_entry_hash);
      }
    } else {
      const seqTag = failingSeq !== null ? " (#" + String(failingSeq) + ")" : "";
      if (card) {
        card.className = "gate-integrity-card integrity-danger";
      }
      if (chainLabel) {
        chainLabel.textContent = "Chain: TAMPER DETECTED" + seqTag;
      }
      if (tamperCopy) {
        const parts = [];
        if (failingSeq !== null) {
          parts.push("failing seq #" + String(failingSeq));
        }
        if (failingLine !== null) {
          parts.push("line " + String(failingLine));
        }
        if (chain.error) {
          parts.push(String(chain.error));
        }
        tamperCopy.textContent = parts.length > 0 ? parts.join(" \u00b7 ") : "SHA-256 prev_hash mismatch detected.";
      }
      if (tamperBanner) {
        tamperBanner.classList.remove("hidden");
      }
      if (auditPill) {
        auditPill.className = "status-pill pill-danger";
        auditPill.textContent = "CHAIN TAMPER DETECTED" + seqTag;
      }
    }
  }

  function renderOverview() {
    updateGlobalChrome();
    const ov = state.overview;
    if (!ov) {
      return;
    }

    const modeVal = byId("kpi-mode-value");
    const modeSub = byId("kpi-mode-sub");
    const assetsVal = byId("kpi-assets-value");
    const assetsSub = byId("kpi-assets-sub");
    const breakersVal = byId("kpi-breakers-value");
    const breakersSub = byId("kpi-breakers-sub");
    const hitlVal = byId("kpi-hitl-value");
    const hitlSub = byId("kpi-hitl-sub");

    if (modeVal && modeSub) {
      if (ov.mode === "hitl_writes") {
        modeVal.textContent = "HITL_WRITES";
        modeVal.className = "kpi-value mono tone-warn";
        modeSub.textContent = "Writes require HITL operator sign-off";
      } else {
        modeVal.textContent = "READ_ONLY";
        modeVal.className = "kpi-value mono tone-safe";
        modeSub.textContent = "Master kill-switch active";
      }
    }

    const assets = Array.isArray(ov.assets) ? ov.assets : [];
    const schemes = Array.from(new Set(assets.map((a) => a.scheme).filter(Boolean)));
    if (assetsVal && assetsSub) {
      assetsVal.textContent = String(assets.length);
      assetsSub.textContent = schemes.length > 0 ? schemes.join(", ") : "No assets configured";
    }

    let openCount = 0;
    let halfOpenCount = 0;
    let degradedCount = 0;
    assets.forEach((a) => {
      const b = normalizeBreakerState(a.breaker_state);
      if (b === "open") {
        openCount += 1;
      } else if (b === "half_open") {
        halfOpenCount += 1;
      }
      if (normalizeHealthStatus(a.health_status) === "degraded") {
        degradedCount += 1;
      }
    });
    if (breakersVal && breakersSub) {
      if (openCount === 0 && halfOpenCount === 0) {
        breakersVal.textContent = "ALL CLOSED";
        breakersVal.className = degradedCount > 0 ? "kpi-value mono tone-warn" : "kpi-value mono tone-safe";
      } else {
        breakersVal.textContent = String(openCount) + " OPEN / " + String(halfOpenCount) + " PROBE";
        breakersVal.className = openCount > 0 ? "kpi-value mono tone-danger" : "kpi-value mono tone-warn";
      }
      const baseSub = String(assets.length) + " monitored outbound endpoints";
      breakersSub.textContent = degradedCount > 0 ? baseSub + " \u00b7 " + String(degradedCount) + " degraded" : baseSub;
    }

    if (hitlVal && hitlSub) {
      const count = typeof ov.pending_hitl_count === "number" ? ov.pending_hitl_count : state.pendingApprovals.length;
      const ttl = typeof ov.hitl_timeout_secs === "number" ? ov.hitl_timeout_secs : 120;
      hitlVal.textContent = String(count);
      hitlVal.className = count > 0 ? "kpi-value mono tone-warn" : "kpi-value mono";
      hitlSub.textContent = "TTL " + String(ttl) + "s \u00b7 Sync blocking writes";
    }

    const tbody = byId("overview-assets-tbody");
    if (tbody) {
      clearNode(tbody);
      if (assets.length === 0) {
        const tr = el("tr");
        const td = el("td", "empty-cell", "No allowlisted assets reported.");
        td.setAttribute("colspan", "6");
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        assets.forEach((asset) => {
          const tr = el("tr");
          tr.appendChild(el("td", "mono", asset.path || "-"));
          const epText = (asset.scheme ? String(asset.scheme) + " | " : "") + String(asset.endpoint || "-");
          tr.appendChild(el("td", "mono", epText));
          const rps = asset.max_polls_per_second !== undefined ? String(asset.max_polls_per_second) : "-";
          const burst = asset.burst !== undefined ? String(asset.burst) : "-";
          const coalesce = asset.coalesce_window_ms !== undefined ? String(asset.coalesce_window_ms) : "-";
          tr.appendChild(el("td", "mono", rps + " req/s (burst " + burst + ", coalesce " + coalesce + "ms)"));
          const tdHealth = el("td");
          const healthWrap = el("div", "health-cell");
          healthWrap.appendChild(createHealthBadge(asset.health_status));
          healthWrap.appendChild(el("span", "health-last-ok mono", formatLastSuccess(asset.last_success_at_utc_ms)));
          tdHealth.appendChild(healthWrap);
          tr.appendChild(tdHealth);
          const tdBreaker = el("td");
          tdBreaker.appendChild(createBreakerBadge(asset.breaker_state));
          tr.appendChild(tdBreaker);
          const fails = asset.consecutive_failures !== undefined ? String(asset.consecutive_failures) : "0";
          const thresh = asset.failure_threshold !== undefined ? String(asset.failure_threshold) : "-";
          const cooldown = asset.cooldown_secs !== undefined ? String(asset.cooldown_secs) + "s" : "-";
          const probe = asset.probe_in_flight ? " | probe in flight" : "";
          tr.appendChild(el("td", "mono", fails + " / " + thresh + " (cooldown " + cooldown + probe + ")"));
          tbody.appendChild(tr);
        });
      }
    }

    const mcpMeta = byId("overview-mcp-meta");
    const mcpStatus = byId("overview-mcp-status");
    const mcpToolsBox = byId("overview-mcp-tools");
    if (mcpMeta) {
      const stdioLabel = ov.stdio_enabled ? "ON" : "OFF";
      mcpMeta.textContent = "Streamable HTTP: " + (ov.mcp_bind || "127.0.0.1:8788") + " | stdio: " + stdioLabel;
    }
    const tools = Array.isArray(ov.mcp_tools) && ov.mcp_tools.length > 0 ? ov.mcp_tools : DEFAULT_MCP_TOOLS;
    if (mcpStatus) {
      mcpStatus.textContent = String(tools.length) + " TOOLS";
    }
    if (mcpToolsBox) {
      clearNode(mcpToolsBox);
      tools.forEach((tool) => {
        const name = typeof tool === "string" ? tool : tool && tool.name ? String(tool.name) : "tool";
        mcpToolsBox.appendChild(el("span", "tool-chip", name));
      });
    }

    const tailBox = byId("overview-audit-tail");
    if (tailBox) {
      clearNode(tailBox);
      const recent = Array.isArray(ov.recent_audit) ? ov.recent_audit.slice(0, 3) : [];
      if (recent.length === 0) {
        tailBox.appendChild(el("div", "empty-state", "No audit records yet."));
      } else {
        recent.forEach((entry) => {
          const row = el("div", "audit-tail-row mono");
          row.appendChild(el("span", "meta-chip", "#" + String(entry.seq)));
          const dec = String(entry.decision || entry.category || "EVENT").toUpperCase();
          const pillCls = dec.includes("DENY") || dec.includes("FAIL") || dec.includes("TRIP") || dec.includes("REJECT") || dec.includes("EXPIRE")
            ? "status-pill pill-danger"
            : dec.includes("HITL") || dec.includes("WARN") || dec.includes("PENDING")
              ? "status-pill pill-warn"
              : "status-pill pill-safe";
          row.appendChild(el("span", pillCls, dec));
          const summary = String(entry.event_type || "") + " " + String(entry.target || "-");
          row.appendChild(el("span", "audit-tail-target", summary.trim()));
          tailBox.appendChild(row);
        });
      }
    }
  }

  function renderHitlCard(item, isTerminal) {
    const id = String(item.approval_id || "");
    const rawState = String(item.state || (isTerminal ? "resolved" : "pending"));
    const lowerState = rawState.toLowerCase();
    const isPending = !isTerminal && lowerState === "pending";
    const expiresMs = typeof item.expires_at_utc_ms === "number" ? item.expires_at_utc_ms : 0;
    const remainingMs = expiresMs - Date.now();
    const isExpired = expiresMs > 0 && remainingMs <= 0;
    const isSubmitting = state.submittingIds.has(id);
    const cardErr = state.cardErrors.get(id) || "";

    let cardClass = "hitl-card";
    if (lowerState === "executed" || lowerState === "approved") {
      cardClass += " card-executed";
    } else if (lowerState === "rejected") {
      cardClass += " card-rejected";
    } else if (lowerState === "failed" || lowerState === "writefailed") {
      cardClass += " card-failed";
    } else if (lowerState === "expired" || isExpired) {
      cardClass += " card-expired";
    }

    const card = el("article", cardClass);
    card.dataset.approvalId = id;

    const header = el("div", "hitl-card-header");
    const idCluster = el("div", "hitl-id-cluster");
    idCluster.appendChild(el("span", "hitl-approval-id mono", id || "approval"));
    idCluster.appendChild(createStatePill(isExpired && isPending ? "expired" : rawState));
    header.appendChild(idCluster);

    const ttlBadge = el("span", "hitl-ttl");
    ttlBadge.dataset.expiresAt = String(expiresMs);
    if (isPending) {
      if (isExpired) {
        ttlBadge.textContent = "TTL REMAINING: 00:00 (EXPIRED)";
        ttlBadge.classList.add("ttl-expired");
      } else {
        ttlBadge.textContent = "TTL REMAINING: " + formatMmSs(remainingMs);
        if (remainingMs <= 60000) {
          ttlBadge.classList.add("ttl-warn");
        }
      }
    } else {
      ttlBadge.textContent = "TERMINAL: " + rawState.toUpperCase();
      if (lowerState === "expired" || lowerState === "rejected" || lowerState === "failed") {
        ttlBadge.classList.add("ttl-expired");
      }
    }
    header.appendChild(ttlBadge);
    card.appendChild(header);

    const body = el("div", "hitl-body-grid");
    const left = el("div", "spec-list");

    const rowPath = el("div", "spec-row");
    rowPath.appendChild(el("span", "spec-key", "ISA-95 PATH"));
    rowPath.appendChild(el("span", "spec-val mono", item.asset_path || "-"));
    left.appendChild(rowPath);

    const rowTag = el("div", "spec-row");
    rowTag.appendChild(el("span", "spec-key", "TAG & NODE"));
    const tagText = String(item.tag_name || "-") + (item.node ? " (" + String(item.node) + ")" : "");
    rowTag.appendChild(el("span", "spec-val mono", tagText));
    left.appendChild(rowTag);

    const rowClient = el("div", "spec-row");
    rowClient.appendChild(el("span", "spec-key", "MCP CLIENT & REASON"));
    const reasonText = item.reason ? " \u2014 " + String(item.reason) : "";
    rowClient.appendChild(el("span", "spec-val", String(item.client_id || "mcp-client") + reasonText));
    left.appendChild(rowClient);

    if (item.operator_id || item.decision_note) {
      const rowOp = el("div", "spec-row");
      rowOp.appendChild(el("span", "spec-key", "OPERATOR SIGN-OFF"));
      const opParts = [];
      if (item.operator_id) {
        opParts.push(String(item.operator_id));
      }
      if (item.decision_note) {
        opParts.push(String(item.decision_note));
      }
      rowOp.appendChild(el("span", "spec-val mono operator-attribution", opParts.join(" \u00b7 ")));
      left.appendChild(rowOp);
    }

    const right = el("div", "value-box");
    right.appendChild(el("span", "spec-key", "PROPOSED VALUE (PRE-VALIDATED)"));
    right.appendChild(el("div", "proposed-value mono", formatTagValue(item.proposed_value, item.data_type)));
    right.appendChild(el("div", "bounds-meta mono", "Bounds: " + formatBounds(item.bounds) + " | PASS"));
    right.appendChild(el("div", "bounds-meta mono", "Created: " + formatUtcTimestamp(item.created_at_utc_ms)));

    body.appendChild(left);
    body.appendChild(right);
    card.appendChild(body);

    if (cardErr) {
      card.appendChild(el("div", "hitl-card-error mono", cardErr));
    }

    const footer = el("div", "hitl-footer");
    const actionGroup = el("div", "hitl-action-group");

    if (isPending) {
      const approveBtn = el("button", "btn btn-safe", "Approve & Execute Write");
      approveBtn.type = "button";
      approveBtn.dataset.role = "approve-btn";
      approveBtn.dataset.approvalId = id;

      const rejectBtn = el("button", "btn btn-danger", "Reject Write");
      rejectBtn.type = "button";
      rejectBtn.dataset.role = "reject-btn";
      rejectBtn.dataset.approvalId = id;

      if (isSubmitting) {
        approveBtn.disabled = true;
        approveBtn.className = "btn btn-locked";
        approveBtn.textContent = "Submitting (Locked)";
        rejectBtn.disabled = true;
        rejectBtn.textContent = "Submitting (Locked)";
      } else if (!state.sseConnected) {
        approveBtn.disabled = true;
        approveBtn.className = "btn btn-danger";
        approveBtn.textContent = "Blocked (SSE Disconnected)";
        rejectBtn.disabled = false;
      } else if (isExpired) {
        approveBtn.disabled = true;
        approveBtn.className = "btn btn-danger";
        approveBtn.textContent = "Expired (Late Approval Blocked)";
        rejectBtn.disabled = true;
      }

      approveBtn.addEventListener("click", () => {
        submitApprovalDecision(id, "approve");
      });
      rejectBtn.addEventListener("click", () => {
        submitApprovalDecision(id, "reject");
      });

      actionGroup.appendChild(approveBtn);
      actionGroup.appendChild(rejectBtn);
    } else {
      const terminalBadge = el("span", "status-pill pill-info", "DECISION LOCKED");
      actionGroup.appendChild(terminalBadge);
    }

    footer.appendChild(actionGroup);
    footer.appendChild(el("span", "hitl-guardrail-hint mono", "Audit-before-execution enforced; single-use transition"));
    card.appendChild(footer);

    return card;
  }

  function renderApprovals() {
    updateGlobalChrome();
    const queueList = byId("approvals-queue-list");
    if (queueList) {
      clearNode(queueList);
      if (state.pendingApprovals.length === 0) {
        queueList.appendChild(el("div", "panel-card empty-state", "No pending HITL write approvals."));
      } else {
        state.pendingApprovals.forEach((item) => {
          queueList.appendChild(renderHitlCard(item, false));
        });
      }
    }

    const histSection = byId("approvals-history-section");
    const histList = byId("approvals-history-list");
    if (histSection && histList) {
      clearNode(histList);
      if (state.resolvedApprovals.length === 0) {
        histSection.classList.add("hidden");
      } else {
        histSection.classList.remove("hidden");
        state.resolvedApprovals.forEach((item) => {
          histList.appendChild(renderHitlCard(item, true));
        });
      }
    }
  }

  function recordResolvedApproval(dto) {
    if (!dto || !dto.approval_id) {
      return;
    }
    const id = String(dto.approval_id);
    state.pendingApprovals = state.pendingApprovals.filter((a) => String(a.approval_id) !== id);
    state.resolvedApprovals = state.resolvedApprovals.filter((a) => String(a.approval_id) !== id);
    state.resolvedApprovals.unshift(dto);
    if (state.resolvedApprovals.length > 25) {
      state.resolvedApprovals.length = 25;
    }
  }

  async function submitApprovalDecision(approvalId, action) {
    if (state.submittingIds.has(approvalId)) {
      return;
    }
    if (action === "approve" && !state.sseConnected) {
      showToast("APPROVAL BLOCKED", "SSE /api/events is disconnected; resync after reconnecting.", "danger");
      return;
    }

    const operatorId = requireOperatorId("hitl");
    if (!operatorId) {
      return;
    }

    const noteInput = byId("hitl-decision-note");
    const noteRaw = noteInput ? noteInput.value.trim() : "";

    state.submittingIds.add(approvalId);
    state.cardErrors.delete(approvalId);
    renderApprovals();

    const payload = { operator_id: operatorId };
    if (noteRaw) {
      if (action === "approve") {
        payload.note = noteRaw;
      } else {
        payload.reason = noteRaw;
      }
    }

    const endpoint = "/api/approvals/" + encodeURIComponent(approvalId) + "/" + action;
    const res = await apiFetch(endpoint, { method: "POST", body: payload });

    state.submittingIds.delete(approvalId);

    if (res.ok && res.data) {
      recordResolvedApproval(res.data);
      const outcomeLabel = String(res.data.state || action).toUpperCase();
      showToast("HITL " + outcomeLabel, approvalId + " by " + operatorId, action === "approve" ? "safe" : "warn");
      await loadOverview();
      await loadApprovals();
      return;
    }

    const errCode = res.data && res.data.code ? String(res.data.code) : "error";
    const errMsg = res.data && res.data.error ? String(res.data.error) : "Decision rejected by server.";

    if (res.status === 422) {
      setOperatorError("hitl", errMsg);
      state.cardErrors.set(approvalId, "422 UNPROCESSABLE: " + errMsg);
    } else if (res.status === 409 || res.status === 410) {
      const existing = state.pendingApprovals.find((a) => String(a.approval_id) === approvalId);
      const label = res.status === 410 ? "expired" : "conflict";
      if (existing) {
        recordResolvedApproval({
          approval_id: existing.approval_id,
          client_id: existing.client_id,
          asset_path: existing.asset_path,
          tag_name: existing.tag_name,
          node: existing.node,
          data_type: existing.data_type,
          proposed_value: existing.proposed_value,
          bounds: existing.bounds,
          reason: existing.reason,
          created_at_utc_ms: existing.created_at_utc_ms,
          expires_at_utc_ms: existing.expires_at_utc_ms,
          state: label,
          operator_id: operatorId,
          decision_note: errMsg
        });
      }
      state.cardErrors.set(approvalId, String(res.status) + " GONE/CONFLICT: " + errMsg);
      showToast(String(res.status) + " TERMINAL STATE", errMsg, "danger");
    } else if (res.status === 403) {
      state.cardErrors.set(approvalId, "403 DENIED (" + errCode + "): " + errMsg);
    } else if (res.status === 404) {
      state.cardErrors.set(approvalId, "404 NOT FOUND: " + errMsg);
    } else if (res.status === 503) {
      state.cardErrors.set(approvalId, "503 BREAKER OPEN: " + errMsg);
      showToast("503 BREAKER OPEN", errMsg, "danger");
    } else if (res.status === 500) {
      state.cardErrors.set(approvalId, "500 AUDIT/EXECUTION ERROR: " + errMsg);
      showToast("500 AUDIT/EXECUTION ERROR", errMsg, "danger");
    } else if (res.status !== 401) {
      state.cardErrors.set(approvalId, "ERROR (" + String(res.status) + "): " + errMsg);
    }

    renderApprovals();
  }

  function renderAssetTree() {
    const tree = byId("asset-tree-list");
    if (!tree) {
      return;
    }
    clearNode(tree);

    const filter = state.treeFilter.trim().toLowerCase();
    const filtered = state.assets.filter((a) => {
      if (!filter) {
        return true;
      }
      const haystack = (String(a.path || "") + " " + String(a.scheme || "") + " " + String(a.endpoint || "")).toLowerCase();
      return haystack.includes(filter);
    });

    if (filtered.length === 0) {
      tree.appendChild(el("div", "empty-state", "No ISA-95 assets match the filter."));
      return;
    }

    const sorted = filtered.slice().sort((a, b) => String(a.path).localeCompare(String(b.path)));
    let lastSite = "";

    sorted.forEach((asset) => {
      const pathStr = String(asset.path || "");
      const segments = pathStr.split("/").filter(Boolean);
      const siteKey = segments.length >= 2 ? segments[0] + "/" + segments[1] : pathStr;
      if (siteKey !== lastSite) {
        lastSite = siteKey;
        tree.appendChild(el("div", "tree-group-label", siteKey));
      }

      const depth = Math.max(0, Math.min(3, segments.length - 2));
      const row = el("button", "tree-row" + (pathStr === state.selectedAssetPath ? " selected" : ""));
      row.type = "button";
      row.setAttribute("role", "treeitem");
      row.setAttribute("aria-selected", pathStr === state.selectedAssetPath ? "true" : "false");
      row.style.paddingLeft = String(12 + depth * 12) + "px";

      const leaf = segments.length > 0 ? segments.slice(Math.min(2, segments.length - 1)).join("/") : pathStr;
      row.appendChild(el("span", "tree-row-path", leaf + "  (" + pathStr + ")"));
      const brk = normalizeBreakerState(asset.breaker_state).toUpperCase();
      const hlth = normalizeHealthStatus(asset.health_status).toUpperCase();
      const ro = asset.read_only_tag_count !== undefined ? String(asset.read_only_tag_count) : "0";
      const rw = asset.writable_tag_count !== undefined ? String(asset.writable_tag_count) : "0";
      row.appendChild(el("span", "tree-row-meta", "[" + String(asset.scheme || "ot") + " \u00b7 " + hlth + " \u00b7 " + brk + "] RO:" + ro + " W:" + rw));

      row.addEventListener("click", () => {
        selectAsset(pathStr);
      });
      tree.appendChild(row);
    });
  }

  function renderSelectedAssetDetail() {
    const pathEl = byId("selected-asset-path");
    const metaEl = byId("selected-asset-meta");
    const healthEl = byId("selected-asset-health");
    const breakerEl = byId("selected-asset-breaker");
    const tagCountEl = byId("selected-tag-count");
    const tbody = byId("browser-tags-tbody");

    const asset = state.assets.find((a) => String(a.path) === state.selectedAssetPath);
    if (!asset) {
      if (pathEl) {
        pathEl.textContent = "Select an ISA-95 asset";
      }
      if (metaEl) {
        metaEl.textContent = "Click an asset node on the left to inspect its allowlisted tags.";
      }
      if (healthEl) {
        healthEl.className = "status-pill pill-neutral";
        healthEl.textContent = "UNKNOWN";
      }
      if (breakerEl) {
        breakerEl.className = "breaker-badge breaker-neutral";
        breakerEl.textContent = "NO ASSET";
      }
      if (tagCountEl) {
        tagCountEl.textContent = "0 tags";
      }
      if (tbody) {
        clearNode(tbody);
        const tr = el("tr");
        const td = el("td", "empty-cell", "Select an asset to view allowlisted tags.");
        td.setAttribute("colspan", "5");
        tr.appendChild(td);
        tbody.appendChild(tr);
      }
      return;
    }

    if (pathEl) {
      pathEl.textContent = String(asset.path);
    }
    const ovAsset = state.overview && Array.isArray(state.overview.assets)
      ? state.overview.assets.find((a) => String(a.path) === String(asset.path))
      : null;
    if (metaEl) {
      const parts = [String(asset.scheme || "") + " " + String(asset.endpoint || "-")];
      if (ovAsset) {
        parts.push(String(ovAsset.max_polls_per_second) + " req/s (burst " + String(ovAsset.burst) + ")");
        parts.push("coalesce " + String(ovAsset.coalesce_window_ms) + "ms");
      }
      const fails = asset.consecutive_failures !== undefined ? String(asset.consecutive_failures) : "0";
      parts.push("failures " + fails);
      parts.push(formatLastSuccess(asset.last_success_at_utc_ms));
      metaEl.textContent = parts.join(" | ");
    }
    if (healthEl) {
      const replacementHealth = createHealthBadge(asset.health_status);
      healthEl.className = replacementHealth.className;
      healthEl.textContent = replacementHealth.textContent;
    }
    if (breakerEl) {
      const replacement = createBreakerBadge(asset.breaker_state);
      breakerEl.className = replacement.className;
      breakerEl.textContent = replacement.textContent;
    }

    const tags = state.selectedAssetTags;
    if (tagCountEl) {
      tagCountEl.textContent = String(tags.length) + " tags";
    }
    if (tbody) {
      clearNode(tbody);
      if (tags.length === 0) {
        const tr = el("tr");
        const td = el("td", "empty-cell", "No allowlisted tags configured for this asset.");
        td.setAttribute("colspan", "5");
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        tags.forEach((tag) => {
          const tr = el("tr");
          const nameCell = el("td", "mono");
          nameCell.appendChild(el("div", "", String(tag.name || "-")));
          if (tag.node) {
            nameCell.appendChild(el("div", "field-hint", String(tag.node)));
          }
          tr.appendChild(nameCell);
          tr.appendChild(el("td", "mono", String(tag.data_type || "-") + (tag.units ? " (" + String(tag.units) + ")" : "")));
          const accessLabel = String(tag.access || "read") + (tag.approval ? " (" + String(tag.approval) + ")" : "");
          const accessTd = el("td");
          const isWrite = String(tag.access || "").toLowerCase().includes("write");
          accessTd.appendChild(el("span", isWrite ? "status-pill pill-warn" : "status-pill pill-safe", accessLabel));
          tr.appendChild(accessTd);
          tr.appendChild(el("td", "mono", formatBounds(tag.bounds)));
          const actionTd = el("td");
          const readBtn = el("button", "btn btn-secondary", "Read Preview");
          readBtn.type = "button";
          readBtn.addEventListener("click", () => {
            executeReadPreview(String(asset.path), String(tag.name));
          });
          actionTd.appendChild(readBtn);
          tr.appendChild(actionTd);
          tbody.appendChild(tr);
        });
      }
    }
  }

  function setReadPreview(badgeText, badgeClass, bodyText, bodyClass) {
    const badge = byId("read-preview-badge");
    const body = byId("read-preview-body");
    if (badge) {
      badge.textContent = badgeText;
      badge.className = "status-pill " + badgeClass;
    }
    if (body) {
      body.textContent = bodyText;
      body.className = "preview-body mono " + bodyClass;
    }
  }

  async function selectAsset(assetPath) {
    state.selectedAssetPath = assetPath;
    renderAssetTree();
    const res = await apiFetch("/api/tags/list", {
      method: "POST",
      body: { asset_path: assetPath }
    });
    if (res.ok && res.data && Array.isArray(res.data.items)) {
      state.selectedAssetTags = res.data.items;
    } else {
      state.selectedAssetTags = [];
      if (!res.ok && res.status !== 401) {
        const msg = res.data && res.data.error ? String(res.data.error) : "Failed to load tags.";
        setReadPreview(String(res.status) + " ERROR", "pill-danger", msg, "preview-danger");
      }
    }
    renderSelectedAssetDetail();
  }

  async function executeReadPreview(assetPath, tagName) {
    setReadPreview("READING...", "pill-info", "Dispatching GateService::read_tag for " + assetPath + " :: " + tagName, "");
    const res = await apiFetch("/api/tags/read", {
      method: "POST",
      body: { asset_path: assetPath, tag: tagName },
      silent404: true
    });

    if (res.ok && res.data) {
      const lines = [
        "Asset: " + String(res.data.asset_path || assetPath),
        "Tag:   " + String(res.data.tag || tagName),
        "Value: " + formatTagValue(res.data.value, res.data.data_type),
        "Coalesced: " + String(Boolean(res.data.coalesced)),
        "Timestamp: " + formatUtcTimestamp(res.data.timestamp_utc_ms)
      ];
      setReadPreview("200 OK", "pill-safe", lines.join("\n"), "preview-safe");
      await loadOverview();
      await loadAssets();
      return;
    }

    const errMsg = res.data && res.data.error ? String(res.data.error) : "Read denied or failed closed.";
    if (res.status === 503) {
      setReadPreview("OPEN (FAST-FAIL)", "pill-danger", "503 BreakerOpen \u2014 PLC call skipped fail-closed.\n" + errMsg, "preview-danger");
    } else if (res.status === 429) {
      setReadPreview("429 RATE LIMITED", "pill-warn", "429 RateLimitExceeded \u2014 max_polls_per_second budget exhausted.\n" + errMsg, "preview-warn");
    } else if (res.status === 500) {
      setReadPreview("500 AUDIT ERROR", "pill-danger", "500 AuditWriteFailed \u2014 tag value withheld because audit append/fsync failed.\n" + errMsg, "preview-danger");
    } else if (res.status === 404) {
      setReadPreview("404 NOT FOUND", "pill-warn", "404 NotFound \u2014 " + errMsg, "preview-warn");
    } else if (res.status !== 401) {
      setReadPreview(String(res.status) + " ERROR", "pill-danger", errMsg, "preview-danger");
    }
    await loadOverview();
    await loadAssets();
  }

  function renderPolicyView() {
    updateGlobalChrome();
    const policy = state.policy;
    const mode = policy && policy.mode ? policy.mode : state.overview && state.overview.mode ? state.overview.mode : "read_only";
    const btnReadOnly = byId("btn-mode-readonly");
    const btnHitl = byId("btn-mode-hitl");
    const switchCopy = byId("master-switch-copy");
    const batchChip = byId("policy-batch-chip");
    const cardsBox = byId("policy-tag-cards");
    const yamlArea = byId("policy-yaml-textarea");
    const saveBtn = byId("btn-policy-save");

    if (btnReadOnly && btnHitl) {
      btnReadOnly.className = "seg-btn" + (mode === "read_only" ? " active-safe" : "");
      btnHitl.className = "seg-btn" + (mode === "hitl_writes" ? " active-warn" : "");
      btnReadOnly.disabled = state.policyModeSubmitting;
      btnHitl.disabled = state.policyModeSubmitting;
    }

    if (switchCopy) {
      if (mode === "read_only") {
        switchCopy.textContent = "READ_ONLY active: all write and setpoint requests are denied unconditionally prior to HITL enqueue.";
      } else {
        switchCopy.textContent = "HITL_WRITES active: writes require explicit human approval with operator sign-off and audit-before-execution.";
      }
    }

    if (batchChip && policy && policy.max_read_batch_size !== undefined) {
      batchChip.textContent = "batch max: " + String(policy.max_read_batch_size);
    }

    if (yamlArea && policy && typeof policy.yaml === "string" && !state.policyDirty) {
      yamlArea.value = policy.yaml;
    }

    if (saveBtn) {
      if (state.policySaveBlocked) {
        saveBtn.disabled = true;
        saveBtn.textContent = "Save Blocked";
      } else {
        saveBtn.disabled = false;
        saveBtn.textContent = "Validate & Save Atomically";
      }
    }

    if (cardsBox) {
      clearNode(cardsBox);
      const assets = policy && Array.isArray(policy.assets) ? policy.assets : [];
      let count = 0;
      assets.forEach((asset) => {
        const tags = Array.isArray(asset.tags) ? asset.tags : [];
        tags.forEach((tag) => {
          count += 1;
          const card = el("div", "policy-tag-card");
          const top = el("div", "policy-tag-top");
          top.appendChild(el("span", "policy-tag-name", String(asset.path || "-") + " :: " + String(tag.name || "-")));

          const isWritable = String(tag.access || "").toLowerCase().includes("write");
          if (isWritable && mode === "read_only") {
            top.appendChild(el("span", "status-pill pill-danger", "blocked by read_only"));
          } else if (isWritable) {
            top.appendChild(el("span", "status-pill pill-warn", "write (" + String(tag.approval || "hitl_required") + ")"));
          } else {
            top.appendChild(el("span", "status-pill pill-safe", "read"));
          }
          card.appendChild(top);
          card.appendChild(el("div", "policy-tag-meta", "type: " + String(tag.data_type || "-") + " | bounds: " + formatBounds(tag.bounds)));
          cardsBox.appendChild(card);
        });
      });
      if (count === 0) {
        cardsBox.appendChild(el("div", "empty-state", "No policy tags loaded."));
      }
    }
  }

  function setDryRunBadge(text, pillClass) {
    const pill = byId("policy-dryrun-pill");
    if (pill) {
      pill.textContent = text;
      pill.className = "status-pill " + pillClass;
    }
  }

  function showPolicyErrors(title, errors) {
    const panel = byId("policy-validation-panel");
    const titleEl = byId("policy-validation-title");
    const listEl = byId("policy-validation-errors");
    const saveFeedback = byId("policy-save-feedback");
    if (saveFeedback) {
      saveFeedback.classList.add("hidden");
    }
    if (!panel || !titleEl || !listEl) {
      return;
    }
    titleEl.textContent = title;
    clearNode(listEl);
    const items = Array.isArray(errors) && errors.length > 0 ? errors : ["Validation failed without detailed errors."];
    items.forEach((err) => {
      listEl.appendChild(el("li", "", String(err)));
    });
    panel.classList.remove("hidden");
  }

  function hidePolicyErrors() {
    const panel = byId("policy-validation-panel");
    if (panel) {
      panel.classList.add("hidden");
    }
  }

  async function togglePolicyMode(targetMode) {
    const operatorId = requireOperatorId("policy");
    if (!operatorId) {
      return;
    }
    state.policyModeSubmitting = true;
    renderPolicyView();

    const feedback = byId("policy-mode-feedback");
    const res = await apiFetch("/api/policy/mode", {
      method: "POST",
      body: { mode: targetMode, operator_id: operatorId }
    });
    state.policyModeSubmitting = false;

    if (res.ok && res.data) {
      if (state.policy) {
        state.policy.mode = res.data.mode;
      }
      if (state.overview) {
        state.overview.mode = res.data.mode;
      }
      if (feedback) {
        feedback.textContent = "Mode set to " + String(res.data.mode).toUpperCase() + " by " + operatorId;
      }
      showToast("POLICY MODE UPDATED", String(res.data.mode).toUpperCase() + " by " + operatorId, res.data.mode === "read_only" ? "safe" : "warn");
      await loadOverview();
      await loadPolicy();
    } else if (res.status === 422) {
      const msg = res.data && res.data.error ? String(res.data.error) : "Invalid mode or operator_id";
      if (msg.toLowerCase().includes("operator")) {
        setOperatorError("policy", msg);
      }
      if (feedback) {
        feedback.textContent = "422: " + msg;
      }
    } else if (res.status !== 401) {
      const msg = res.data && res.data.error ? String(res.data.error) : "Mode toggle failed.";
      if (feedback) {
        feedback.textContent = msg;
      }
    }

    renderPolicyView();
  }

  async function validatePolicyYaml() {
    const textarea = byId("policy-yaml-textarea");
    const yaml = textarea ? textarea.value : "";
    setDryRunBadge("DRY-RUN: CHECKING...", "pill-info");
    const res = await apiFetch("/api/policy/validate", {
      method: "POST",
      body: { yaml: yaml }
    });

    if (res.ok && res.data && res.data.valid) {
      state.policySaveBlocked = false;
      hidePolicyErrors();
      const assetsN = res.data.asset_count !== undefined ? String(res.data.asset_count) : "0";
      const tagsN = res.data.tag_count !== undefined ? String(res.data.tag_count) : "0";
      setDryRunBadge("DRY-RUN: PASS (" + assetsN + " assets / " + tagsN + " tags)", "pill-safe");
      renderPolicyView();
      return true;
    }

    const errs = res.data && Array.isArray(res.data.errors) && res.data.errors.length > 0
      ? res.data.errors
      : [res.data && res.data.error ? String(res.data.error) : "Policy validation failed."];
    state.policySaveBlocked = true;
    setDryRunBadge("DRY-RUN: FAIL (" + String(errs.length) + " ERRORS)", "pill-danger");
    showPolicyErrors("Dry-run validation failed — atomic save blocked", errs);
    renderPolicyView();
    return false;
  }

  async function savePolicyYaml() {
    const operatorId = requireOperatorId("policy");
    if (!operatorId) {
      return;
    }
    const textarea = byId("policy-yaml-textarea");
    const yaml = textarea ? textarea.value : "";
    const saveFeedback = byId("policy-save-feedback");

    const res = await apiFetch("/api/policy", {
      method: "PUT",
      body: { yaml: yaml, operator_id: operatorId }
    });

    if (res.ok && res.data) {
      state.policyDirty = false;
      state.policySaveBlocked = false;
      hidePolicyErrors();
      if (state.policy) {
        state.policy.mode = res.data.mode;
        state.policy.yaml = res.data.yaml;
      }
      setDryRunBadge("SAVED ATOMICALLY", "pill-safe");
      if (saveFeedback) {
        saveFeedback.textContent = "Saved atomically (" + String(res.data.asset_count || 0) + " assets, mode " + String(res.data.mode) + ") by " + operatorId;
        saveFeedback.classList.remove("hidden");
      }
      showToast("POLICY SAVED", "Atomic swap complete by " + operatorId, "safe");
      await loadOverview();
      await loadPolicy();
      await loadAssets();
      return;
    }

    const errs = res.data && Array.isArray(res.data.errors) && res.data.errors.length > 0
      ? res.data.errors
      : [res.data && res.data.error ? String(res.data.error) : "Atomic save failed."];

    if (res.status === 422) {
      const joined = errs.join(" ");
      if (joined.toLowerCase().includes("operator_id")) {
        setOperatorError("policy", joined);
      }
      state.policySaveBlocked = true;
      setDryRunBadge("DRY-RUN: FAIL (" + String(errs.length) + " ERRORS)", "pill-danger");
      showPolicyErrors("Policy save blocked by validation", errs);
    } else if (res.status === 500) {
      setDryRunBadge("SAVE FAILED (500)", "pill-danger");
      showPolicyErrors("Atomic policy persistence failed — prior policy preserved", errs);
      showToast("500 POLICY SAVE ERROR", errs[0], "danger");
    }
    renderPolicyView();
  }

  function renderAuditTable() {
    updateAuditChainChrome();
    const tbody = byId("audit-log-tbody");
    if (!tbody) {
      return;
    }
    clearNode(tbody);

    if (state.auditEntries.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No audit entries match the current filter.");
      td.setAttribute("colspan", "6");
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    state.auditEntries.forEach((entry) => {
      const chainOk = entry.chain_ok !== false;
      const tr = el("tr", chainOk ? "" : "row-tamper");
      tr.appendChild(el("td", "", "#" + String(entry.seq)));
      tr.appendChild(el("td", "", formatUtcTimestamp(entry.timestamp_utc_ms)));

      const evtTd = el("td");
      const dec = String(entry.decision || entry.category || "EVENT").toUpperCase();
      const cls = dec.includes("DENY") || dec.includes("FAIL") || dec.includes("TRIP") || dec.includes("REJECT") || dec.includes("EXPIRE")
        ? "status-pill pill-danger"
        : dec.includes("HITL") || dec.includes("PENDING")
          ? "status-pill pill-warn"
          : "status-pill pill-safe";
      evtTd.appendChild(el("span", cls, dec));
      if (entry.event_type) {
        evtTd.appendChild(el("div", "field-hint", String(entry.event_type)));
      }
      tr.appendChild(evtTd);

      const targetTd = el("td");
      targetTd.appendChild(el("div", "", String(entry.target || "-")));
      if (entry.detail) {
        targetTd.appendChild(el("div", "field-hint", String(entry.detail)));
      }
      tr.appendChild(targetTd);

      tr.appendChild(el("td", entry.operator_id ? "operator-attribution" : "field-hint", entry.operator_id ? String(entry.operator_id) : "-"));

      const hashTd = el("td");
      hashTd.appendChild(el("span", "", shortHash(entry.entry_hash) + " "));
      hashTd.appendChild(el("span", chainOk ? "hash-ok" : "hash-tamper", chainOk ? "[OK]" : "[TAMPER]"));
      tr.appendChild(hashTd);

      tbody.appendChild(tr);
    });
  }

  async function loadOverview() {
    const res = await apiFetch("/api/overview");
    if (res.ok && res.data) {
      state.overview = res.data;
      if (res.data.audit_chain) {
        state.auditChain = res.data.audit_chain;
      }
      if (Array.isArray(res.data.assets) && state.assets.length === 0) {
        state.assets = res.data.assets;
      }
      renderOverview();
      renderPolicyView();
    }
  }

  async function loadApprovals() {
    const res = await apiFetch("/api/approvals");
    if (res.ok && res.data && Array.isArray(res.data.items)) {
      state.pendingApprovals = res.data.items.filter((i) => String(i.state || "pending").toLowerCase() === "pending");
      renderApprovals();
    }
  }

  async function loadAssets() {
    const res = await apiFetch("/api/assets");
    if (res.ok && res.data && Array.isArray(res.data.items)) {
      state.assets = res.data.items;
      renderAssetTree();
      if (!state.selectedAssetPath && state.assets.length > 0) {
        await selectAsset(String(state.assets[0].path));
      } else {
        renderSelectedAssetDetail();
      }
    }
  }

  async function loadPolicy() {
    const res = await apiFetch("/api/policy");
    if (res.ok && res.data) {
      state.policy = res.data;
      renderPolicyView();
    }
  }

  async function loadAudit() {
    const params = new URLSearchParams();
    params.set("limit", "200");
    if (state.auditCategory) {
      params.set("category", state.auditCategory);
    }
    if (state.auditQuery.trim().length > 0) {
      params.set("q", state.auditQuery.trim());
    }
    const res = await apiFetch("/api/audit?" + params.toString());
    if (res.ok && res.data) {
      state.auditEntries = Array.isArray(res.data.entries) ? res.data.entries : [];
      if (res.data.chain) {
        state.auditChain = res.data.chain;
      }
      renderAuditTable();
    }
  }

  async function verifyFullChain() {
    const res = await apiFetch("/api/audit/verify", { method: "POST" });
    if (res.ok && res.data) {
      state.auditChain = res.data;
      updateAuditChainChrome();
      if (res.data.verified) {
        showToast("CHAIN VERIFIED", "Verified " + String(res.data.verified_entries || 0) + " entries (SHA-256).", "safe");
      } else {
        showToast("CHAIN TAMPER DETECTED", "Failing seq #" + String(res.data.failing_seq), "danger");
      }
      await loadAudit();
    }
  }

  async function resyncAll() {
    await loadOverview();
    await loadApprovals();
    await loadAssets();
    await loadPolicy();
    await loadAudit();
    if (!state.authRequired && !state.sseConnected) {
      connectSse();
    }
  }

  function closeSse() {
    if (state.sseSource) {
      state.sseSource.close();
      state.sseSource = null;
    }
    if (state.sseReconnectTimer) {
      window.clearTimeout(state.sseReconnectTimer);
      state.sseReconnectTimer = null;
    }
    if (state.sseCountdownTimer) {
      window.clearInterval(state.sseCountdownTimer);
      state.sseCountdownTimer = null;
    }
    state.sseConnected = false;
  }

  function updateSseCountdownLabel() {
    const label = byId("sse-reconnect-copy");
    if (!label) {
      return;
    }
    const rem = Math.max(0, Math.ceil((state.sseNextRetryAtMs - Date.now()) / 1000));
    label.textContent = rem > 0 ? "Reconnecting in " + String(rem) + "s..." : "Reconnecting now...";
  }

  function scheduleSseReconnect() {
    if (state.authRequired || state.sseReconnectTimer) {
      return;
    }
    const delay = Math.min(state.sseRetryDelayMs, 15000);
    state.sseNextRetryAtMs = Date.now() + delay;
    state.sseRetryDelayMs = Math.min(delay * 2, 15000);
    updateSseCountdownLabel();
    if (!state.sseCountdownTimer) {
      state.sseCountdownTimer = window.setInterval(updateSseCountdownLabel, 500);
    }
    state.sseReconnectTimer = window.setTimeout(() => {
      state.sseReconnectTimer = null;
      connectSse();
    }, delay);
  }

  function parseSseJson(event) {
    if (!event || !event.data) {
      return null;
    }
    try {
      return JSON.parse(event.data);
    } catch (_err) {
      return null;
    }
  }

  function connectSse() {
    if (state.authRequired || typeof window.EventSource !== "function") {
      return;
    }
    closeSse();

    const source = new window.EventSource("/api/events", { withCredentials: true });
    state.sseSource = source;

    source.addEventListener("open", () => {
      state.sseConnected = true;
      state.sseRetryDelayMs = 2000;
      if (state.sseCountdownTimer) {
        window.clearInterval(state.sseCountdownTimer);
        state.sseCountdownTimer = null;
      }
      updateGlobalChrome();
      renderApprovals();
    });

    source.addEventListener("error", () => {
      state.sseConnected = false;
      source.close();
      state.sseSource = null;
      updateGlobalChrome();
      renderApprovals();
      scheduleSseReconnect();
    });

    source.addEventListener("hitl_requested", (event) => {
      const payload = parseSseJson(event);
      if (payload && payload.approval_id) {
        const exists = state.pendingApprovals.some((i) => String(i.approval_id) === String(payload.approval_id));
        if (!exists && payload.asset_path) {
          state.pendingApprovals.unshift(payload);
        }
        showToast("HITL APPROVAL REQUESTED", String(payload.approval_id) + (payload.tag_name ? " (" + String(payload.tag_name) + ")" : ""), "warn");
      }
      loadApprovals();
      loadOverview();
    });

    source.addEventListener("hitl_state_changed", (event) => {
      const payload = parseSseJson(event);
      if (payload && payload.approval_id && payload.state && String(payload.state).toLowerCase() !== "pending") {
        recordResolvedApproval(payload);
      }
      loadApprovals();
      loadOverview();
    });

    source.addEventListener("breaker_state_changed", () => {
      loadOverview();
      loadAssets();
    });

    source.addEventListener("policy_mode_changed", () => {
      loadOverview();
      loadPolicy();
    });

    source.addEventListener("audit_recorded", () => {
      loadOverview();
      if (state.activeView === "audit") {
        loadAudit();
      }
    });
  }

  function startTtlTicker() {
    if (state.ttlTimer) {
      window.clearInterval(state.ttlTimer);
    }
    state.ttlTimer = window.setInterval(() => {
      const badges = document.querySelectorAll(".hitl-ttl[data-expires-at]");
      const now = Date.now();
      badges.forEach((badge) => {
        const card = badge.closest(".hitl-card");
        if (!card) {
          return;
        }
        const id = card.dataset.approvalId;
        const isPending = state.pendingApprovals.some((a) => String(a.approval_id) === id);
        if (!isPending) {
          return;
        }
        const expiresAt = Number(badge.dataset.expiresAt);
        if (!Number.isFinite(expiresAt) || expiresAt <= 0) {
          return;
        }
        const rem = expiresAt - now;
        if (rem <= 0) {
          badge.textContent = "TTL REMAINING: 00:00 (EXPIRED)";
          badge.className = "hitl-ttl ttl-expired";
          card.classList.add("card-expired");
          const approveBtn = card.querySelector("button[data-role='approve-btn']");
          const rejectBtn = card.querySelector("button[data-role='reject-btn']");
          if (approveBtn && !state.submittingIds.has(id)) {
            approveBtn.disabled = true;
            approveBtn.className = "btn btn-danger";
            approveBtn.textContent = "Expired (Late Approval Blocked)";
          }
          if (rejectBtn && !state.submittingIds.has(id)) {
            rejectBtn.disabled = true;
          }
        } else {
          badge.textContent = "TTL REMAINING: " + formatMmSs(rem);
          badge.className = rem <= 60000 ? "hitl-ttl ttl-warn" : "hitl-ttl";
        }
      });
    }, 1000);
  }

  function switchView(viewId) {
    if (!VIEW_IDS.includes(viewId)) {
      return;
    }
    state.activeView = viewId;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const active = btn.dataset.view === viewId;
      btn.classList.toggle("active", active);
      if (active) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    VIEW_IDS.forEach((id) => {
      const section = byId("view-" + id);
      if (section) {
        section.classList.toggle("active", id === viewId);
      }
    });
    if (viewId === "overview") {
      loadOverview();
    } else if (viewId === "approvals") {
      loadApprovals();
    } else if (viewId === "browser") {
      loadAssets();
    } else if (viewId === "policy") {
      loadPolicy();
    } else if (viewId === "audit") {
      loadAudit();
    }
  }

  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        switchView(btn.dataset.view);
      });
    });

    const btnDismissErr = byId("btn-dismiss-error");
    if (btnDismissErr) {
      btnDismissErr.addEventListener("click", hideRuntimeBanner);
    }

    const btnResync = byId("btn-resync-queue");
    if (btnResync) {
      btnResync.addEventListener("click", () => {
        resyncAll();
      });
    }

    const btnTamperInspect = byId("btn-tamper-inspect");
    if (btnTamperInspect) {
      btnTamperInspect.addEventListener("click", () => {
        switchView("audit");
      });
    }

    const btnRefreshOv = byId("btn-refresh-overview");
    if (btnRefreshOv) {
      btnRefreshOv.addEventListener("click", loadOverview);
    }

    const btnRefreshApprovals = byId("btn-refresh-approvals");
    if (btnRefreshApprovals) {
      btnRefreshApprovals.addEventListener("click", loadApprovals);
    }

    const hitlOpInput = byId("hitl-operator-id");
    if (hitlOpInput) {
      hitlOpInput.addEventListener("input", () => {
        syncOperatorId(hitlOpInput.value, "hitl-operator-id");
      });
    }

    const policyOpInput = byId("policy-operator-id");
    if (policyOpInput) {
      policyOpInput.addEventListener("input", () => {
        syncOperatorId(policyOpInput.value, "policy-operator-id");
      });
    }

    const btnRefreshAssets = byId("btn-refresh-assets");
    if (btnRefreshAssets) {
      btnRefreshAssets.addEventListener("click", loadAssets);
    }

    const treeFilter = byId("asset-tree-filter");
    if (treeFilter) {
      treeFilter.addEventListener("input", () => {
        state.treeFilter = treeFilter.value;
        renderAssetTree();
      });
    }

    const btnReloadPolicy = byId("btn-reload-policy");
    if (btnReloadPolicy) {
      btnReloadPolicy.addEventListener("click", () => {
        state.policyDirty = false;
        state.policySaveBlocked = false;
        hidePolicyErrors();
        setDryRunBadge("DRY-RUN: IDLE", "pill-info");
        loadPolicy();
      });
    }

    const btnModeRo = byId("btn-mode-readonly");
    if (btnModeRo) {
      btnModeRo.addEventListener("click", () => {
        togglePolicyMode("read_only");
      });
    }

    const btnModeHitl = byId("btn-mode-hitl");
    if (btnModeHitl) {
      btnModeHitl.addEventListener("click", () => {
        togglePolicyMode("hitl_writes");
      });
    }

    const yamlArea = byId("policy-yaml-textarea");
    if (yamlArea) {
      yamlArea.addEventListener("input", () => {
        state.policyDirty = true;
        if (state.policySaveBlocked) {
          state.policySaveBlocked = false;
        }
        setDryRunBadge("DRY-RUN: MODIFIED", "pill-warn");
        renderPolicyView();
      });
    }

    const btnValidate = byId("btn-policy-validate");
    if (btnValidate) {
      btnValidate.addEventListener("click", validatePolicyYaml);
    }

    const btnSave = byId("btn-policy-save");
    if (btnSave) {
      btnSave.addEventListener("click", savePolicyYaml);
    }

    document.querySelectorAll(".filter-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.querySelectorAll(".filter-chip").forEach((c) => {
          c.classList.remove("active");
        });
        chip.classList.add("active");
        state.auditCategory = chip.dataset.category || "ALL";
        loadAudit();
      });
    });

    const auditSearch = byId("audit-search-input");
    if (auditSearch) {
      auditSearch.addEventListener("input", () => {
        state.auditQuery = auditSearch.value;
        if (state.auditSearchTimer) {
          window.clearTimeout(state.auditSearchTimer);
        }
        state.auditSearchTimer = window.setTimeout(loadAudit, 250);
      });
    }

    const btnVerifyChain = byId("btn-verify-chain");
    if (btnVerifyChain) {
      btnVerifyChain.addEventListener("click", verifyFullChain);
    }

    const authForm = byId("auth-gate-form");
    if (authForm) {
      authForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const tokenInput = byId("auth-token-input");
        const errEl = byId("auth-gate-error");
        const token = tokenInput ? tokenInput.value.trim() : "";
        if (!token) {
          if (errEl) {
            errEl.textContent = "Token must be non-empty.";
            errEl.classList.remove("hidden");
          }
          return;
        }
        const res = await apiFetch("/api/auth/session", {
          method: "POST",
          body: { token: token },
          skipAuthGate: true
        });
        if (res.ok && res.data && res.data.authenticated) {
          closeAuthGate();
          showToast("SESSION AUTHENTICATED", "Verified operator token.", "safe");
          await resyncAll();
        } else if (errEl) {
          const msg = res.data && res.data.error ? String(res.data.error) : "Invalid operator access token.";
          errEl.textContent = "401 UNAUTHORIZED: " + msg;
          errEl.classList.remove("hidden");
        }
      });
    }
  }

  async function init() {
    bindEvents();
    startTtlTicker();
    updateGlobalChrome();
    await loadOverview();
    if (state.authRequired) {
      return;
    }
    connectSse();
    await Promise.all([loadApprovals(), loadAssets(), loadPolicy(), loadAudit()]);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
