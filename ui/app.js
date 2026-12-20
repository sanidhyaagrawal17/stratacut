// StrataCut zero-build UI controller (vanilla ES module).

const SEVERITY_RANK = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const THEME_KEY = "stratacut-color-scheme";
const LEGACY_THEME_KEY = "stratacut-theme";
const DRAWER_MIN_PX = 140;
const DRAWER_MAX_RATIO = 0.62;
const DRAWER_KEY_STEP = 24;
const ZOOM_MIN = 0.35;
const ZOOM_MAX = 2.4;
const CLICK_DRAG_THRESHOLD = 4;

const SAMPLE_BUNDLE = {
  name: "sample-aws-eks-irsa",
  tf: `resource "aws_iam_role" "worker_role" {
  name = "eks_worker_role"
  assume_role_policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "IrsaTrust",
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLEOIDC"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLEOIDC:sub": "system:serviceaccount:shop:worker-irsa"
        }
      }
    }
  ]
}
  POLICY
}

resource "aws_iam_role" "admin_role" {
  name = "prod_admin_role"
  assume_role_policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustWorker",
      "Effect": "Allow",
      "Principal": {
        "AWS": ["arn:aws:iam::111122223333:role/eks_worker_role"]
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "worker_policy" {
  name = "worker_policy"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PassAny",
      "Effect": "Allow",
      "Action": ["iam:PassRole"],
      "Resource": ["*"]
    },
    {
      "Sid": "ReadUploads",
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": ["arn:aws:s3:::acme-uploads/*"]
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "admin_policy" {
  name = "admin_policy"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AdminAll",
      "Effect": "Allow",
      "Action": ["*"],
      "Resource": ["*"]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "worker_attach" {
  role       = aws_iam_role.worker_role.name
  policy_arn = aws_iam_policy.worker_policy.arn
}

resource "aws_iam_role_policy_attachment" "admin_attach" {
  role       = aws_iam_role.admin_role.name
  policy_arn = aws_iam_policy.admin_policy.arn
}`,
  k8s: `apiVersion: v1
kind: ServiceAccount
metadata:
  name: worker-irsa
  namespace: shop
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/eks_worker_role
---
apiVersion: v1
kind: Service
metadata:
  name: frontend-lb
  namespace: shop
spec:
  type: LoadBalancer
  selector:
    app: frontend
  ports:
    - port: 443
      targetPort: 8443
      protocol: TCP
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: frontend
  namespace: shop
spec:
  replicas: 1
  selector:
    matchLabels:
      app: frontend
  template:
    metadata:
      labels:
        app: frontend
    spec:
      serviceAccountName: default
      containers:
        - name: frontend
          image: ghcr.io/stratacut/app:1.0
          ports:
            - containerPort: 8443
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: backend
  namespace: shop
spec:
  replicas: 1
  selector:
    matchLabels:
      app: backend
  template:
    metadata:
      labels:
        app: backend
    spec:
      serviceAccountName: default
      containers:
        - name: backend
          image: ghcr.io/stratacut/app:1.0
          ports:
            - containerPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: shop
spec:
  replicas: 1
  selector:
    matchLabels:
      app: worker
  template:
    metadata:
      labels:
        app: worker
    spec:
      serviceAccountName: worker-irsa
      containers:
        - name: worker
          image: ghcr.io/stratacut/app:1.0
          ports:
            - containerPort: 9000`,
  flows: `entrypoints:
  - id: ep_internet
    node_id: external:internet
    label: Public Internet
crown_jewels:
  - id: cj_aws_admin
    node_id: aws:resource:*
    label: AWS Prod Admin
    category: admin
expected_flows:
  - id: f_fe_be
    flow_type: network
    source: k8s:deploy:shop/frontend
    target: k8s:deploy:shop/backend
    description: Frontend calls backend
    protocol: TCP
    port: 8080
  - id: f_worker_s3
    flow_type: iam
    source: aws:iam_role:eks_worker_role
    target: aws:resource:arn:aws:s3:::acme-uploads/*
    description: Worker reads uploads bucket
    action: s3:GetObject`,
};

const state = {
  scenarios: [],
  filter: "all",
  searchQuery: "",
  activeScenarioId: null,
  scanId: null,
  scanName: "",
  beforeGraph: null,
  afterGraph: null,
  graphView: "before",
  beforeMetrics: null,
  afterMetrics: null,
  findings: [],
  sortedFindings: [],
  flowResults: [],
  patches: [],
  rejectedCandidates: [],
  sortDesc: true,
  pan: { x: 24, y: 20 },
  zoom: 0.96,
  isFit: true,
  userTransformed: false,
  dragging: false,
  dragMoved: false,
  dragOrigin: { x: 0, y: 0 },
  dragStart: { x: 0, y: 0 },
  nodePositions: new Map(),
  nodeMap: new Map(),
  edgeList: [],
  pinnedNodeId: null,
  focusedPathIdx: null,
  focusedFindingIdx: null,
  focusedFindingNodes: [],
  hoverTarget: null,
  panAnimFrame: 0,
};

const el = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function safeStorageGet(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeStorageSet(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Ignore quota or privacy-mode storage failures.
  }
}

function safeStorageRemove(key) {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Ignore storage removal failures.
  }
}

function prefersReducedMotion() {
  return Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches);
}

function showToast(msg, isError = false) {
  const toast = el("status-toast");
  if (!toast) return;
  toast.textContent = msg;
  toast.classList.toggle("error", isError);
  toast.classList.remove("hidden");
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => toast.classList.add("hidden"), 5000);
}

function showErrorBanner(msg) {
  const banner = el("error-banner");
  el("error-banner-text").textContent = msg;
  banner.classList.remove("hidden");
}

function clearErrorBanner() {
  const banner = el("error-banner");
  banner.classList.add("hidden");
  el("error-banner-text").textContent = "";
}

function extractErrorDetail(body, statusText) {
  const fallback = (statusText || "").trim();
  const trimmed = (body || "").trim();
  if (!trimmed) return fallback || "Request failed";

  let detail = "";
  try {
    const parsed = JSON.parse(trimmed);
    if (typeof parsed?.detail === "string") {
      detail = parsed.detail.trim();
    } else if (Array.isArray(parsed?.detail)) {
      detail = parsed.detail
        .map((item) => {
          if (typeof item === "string") return item;
          const locParts = Array.isArray(item?.loc)
            ? item.loc.filter((part, idx) => !(idx === 0 && part === "body"))
            : [];
          const loc = locParts.join(".");
          const msg = item?.msg || JSON.stringify(item);
          return loc ? `${loc}: ${msg}` : msg;
        })
        .join("; ");
    } else if (typeof parsed?.message === "string") {
      detail = parsed.message.trim();
    } else if (typeof parsed?.error === "string") {
      detail = parsed.error.trim();
    } else {
      detail = trimmed.slice(0, 240);
    }
  } catch {
    detail = trimmed.slice(0, 240);
  }

  return detail || fallback || "Request failed";
}

function formatApiError(action, err) {
  if (err && typeof err.status === "number") {
    return `${action} (HTTP ${err.status}): ${err.detail || err.statusText || "Request failed"}`;
  }
  return `${action}: ${err?.message || String(err)}`;
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const body = await res.text();
    const detail = extractErrorDetail(body, res.statusText);
    const err = new Error(`HTTP ${res.status}: ${detail}`);
    err.status = res.status;
    err.statusText = res.statusText;
    err.detail = detail;
    throw err;
  }
  return res.json();
}

// ---------- Theme (Two-State System-Aware Color Scheme) ----------
function getSystemScheme() {
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function getColorSchemeMeta() {
  let meta = document.querySelector('meta[name="color-scheme"]');
  if (!meta) {
    meta = document.createElement("meta");
    meta.name = "color-scheme";
    meta.content = "light dark";
    document.head.appendChild(meta);
  }
  return meta;
}

function applyColorScheme(stored) {
  const meta = getColorSchemeMeta();
  if (stored === "dark" || stored === "light") {
    meta.setAttribute("content", stored);
  } else {
    meta.setAttribute("content", "light dark");
  }
}

function initTheme() {
  let stored = safeStorageGet(THEME_KEY);
  const legacy = safeStorageGet(LEGACY_THEME_KEY);
  if (stored !== "dark" && stored !== "light" && (legacy === "dark" || legacy === "light")) {
    if (legacy !== getSystemScheme()) {
      safeStorageSet(THEME_KEY, legacy);
      stored = legacy;
    } else {
      safeStorageRemove(THEME_KEY);
      stored = null;
    }
    safeStorageRemove(LEGACY_THEME_KEY);
  } else if (legacy !== null) {
    safeStorageRemove(LEGACY_THEME_KEY);
  }

  applyColorScheme(stored);

  const toggleBtn = el("theme-toggle");
  toggleBtn?.addEventListener("click", () => {
    const currentStored = safeStorageGet(THEME_KEY);
    const systemScheme = getSystemScheme();
    const rendered =
      currentStored === "dark" || currentStored === "light" ? currentStored : systemScheme;
    const target = rendered === "dark" ? "light" : "dark";
    if (target === systemScheme) {
      safeStorageRemove(THEME_KEY);
      applyColorScheme(null);
    } else {
      safeStorageSet(THEME_KEY, target);
      applyColorScheme(target);
    }
  });

  window.addEventListener("storage", (e) => {
    if (e.key === THEME_KEY || e.key === null) {
      applyColorScheme(safeStorageGet(THEME_KEY));
    }
  });
}

// ---------- Scenarios ----------
async function loadScenarios() {
  try {
    state.scenarios = await apiFetch("/api/scenarios");
  } catch (err) {
    state.scenarios = [];
    showToast(formatApiError("Failed to load scenarios", err), true);
  }
  renderScenarioList();
}

function matchesScenarioFilter(scenario) {
  if (state.filter !== "all" && scenario.category !== state.filter) {
    return false;
  }
  const q = state.searchQuery.trim().toLowerCase();
  if (!q) return true;
  const hay = `${scenario.id || ""} ${scenario.title || ""} ${scenario.category || ""} ${scenario.description || ""}`.toLowerCase();
  return hay.includes(q);
}

function renderScenarioList() {
  const container = el("scenario-list");
  const total = state.scenarios.length;
  const items = state.scenarios.filter(matchesScenarioFilter);
  const countEl = el("scenario-count");
  if (countEl) {
    if (!total) {
      countEl.textContent = "0";
    } else if (items.length !== total) {
      countEl.textContent = `${items.length} / ${total}`;
    } else {
      countEl.textContent = String(total);
    }
  }

  if (!items.length) {
    const q = state.searchQuery.trim();
    const reason = q
      ? `No scenarios match "${escapeHtml(q)}".`
      : `No scenarios found for "${escapeHtml(state.filter)}".`;
    container.innerHTML = `<div class="empty-hint">${reason}</div>`;
    return;
  }

  container.innerHTML = items
    .map((s) => {
      const isVuln = Boolean(s.expected_vulnerable);
      const statusLabel = isVuln ? "Expected vulnerable" : "Expected hardened";
      return `
      <button class="scenario-item ${s.id === state.activeScenarioId ? "active" : ""}" data-id="${escapeHtml(s.id)}" type="button">
        <div class="scenario-item-top">
          <span class="scenario-title" title="${escapeHtml(s.title || s.id)}">${escapeHtml(s.title || s.id)}</span>
          <span class="status-dot ${isVuln ? "vuln" : "safe"}" title="${statusLabel}" aria-label="${statusLabel}"></span>
        </div>
        <div class="scenario-sub">
          <span class="mono">${escapeHtml(s.id)}</span>
          <span class="scenario-cat">${escapeHtml(s.category)}</span>
        </div>
      </button>`;
    })
    .join("");

  container.querySelectorAll(".scenario-item").forEach((btn) => {
    btn.addEventListener("click", () => runScenarioScan(btn.dataset.id));
  });
}

// ---------- Scans & Synthesis ----------
function setSnapshotButtons(view) {
  const beforeBtn = el("view-before");
  const afterBtn = el("view-after");
  const isAfter = view === "after";
  beforeBtn.classList.toggle("active", !isAfter);
  beforeBtn.setAttribute("aria-pressed", String(!isAfter));
  afterBtn.classList.toggle("active", isAfter);
  afterBtn.setAttribute("aria-pressed", String(isAfter));
}

function setSynthesizeLabel(text) {
  const label = el("synthesize-btn-label");
  if (label) {
    label.textContent = text;
  } else {
    el("synthesize-btn").textContent = text;
  }
}

async function runScenarioScan(scenarioId) {
  state.activeScenarioId = scenarioId;
  renderScenarioList();
  clearErrorBanner();
  el("scan-title").textContent = `Scanning ${scenarioId}…`;
  el("scan-meta").textContent = "";
  try {
    const summary = await apiFetch(`/api/scans/scenario/${encodeURIComponent(scenarioId)}`, {
      method: "POST",
    });
    await loadScanDetails(summary.scan_id, summary.name || scenarioId, summary);
    showToast(`Scan complete (${summary.attack_path_count} attack paths)`);
  } catch (err) {
    el("scan-title").textContent = `Scan failed — ${scenarioId}`;
    el("scan-meta").textContent = "";
    showErrorBanner(formatApiError("Scan failed", err));
  }
}

async function runCustomScan(name, files) {
  clearErrorBanner();
  el("scan-title").textContent = `Scanning ${name}…`;
  el("scan-meta").textContent = "";
  try {
    const summary = await apiFetch("/api/scans", {
      method: "POST",
      body: JSON.stringify({ name, files }),
    });
    state.activeScenarioId = null;
    renderScenarioList();
    await loadScanDetails(summary.scan_id, name, summary);
    showToast(`Custom scan complete (${summary.attack_path_count} attack paths)`);
    return { ok: true };
  } catch (err) {
    el("scan-title").textContent = `Scan failed — ${name}`;
    el("scan-meta").textContent = "";
    const msg = formatApiError("Custom scan failed", err);
    showErrorBanner(msg);
    return { ok: false, error: msg };
  }
}

async function loadScanDetails(scanId, name, summary) {
  const [graph, findingsResp] = await Promise.all([
    apiFetch(`/api/scans/${encodeURIComponent(scanId)}/graph`),
    apiFetch(`/api/scans/${encodeURIComponent(scanId)}/findings`),
  ]);

  state.scanId = scanId;
  state.scanName = name;
  state.beforeGraph = graph;
  state.afterGraph = null;
  state.graphView = "before";
  state.beforeMetrics = findingsResp.metrics || summary.metrics;
  state.afterMetrics = null;
  state.findings = findingsResp.findings || [];
  state.flowResults = findingsResp.flow_results || [];
  state.patches = [];
  state.rejectedCandidates = [];
  state.userTransformed = false;
  clearFocusState(false);

  el("synthesize-btn").disabled = false;
  el("view-after").disabled = true;
  setSnapshotButtons("before");

  renderAll();
  resetView();
}

async function runSynthesize() {
  if (!state.scanId) return;
  const btn = el("synthesize-btn");
  btn.disabled = true;
  setSynthesizeLabel("Synthesizing…");
  try {
    const res = await apiFetch(`/api/scans/${encodeURIComponent(state.scanId)}/synthesize`, {
      method: "POST",
    });
    state.beforeMetrics = res.before_metrics || state.beforeMetrics;
    state.afterMetrics = res.after_metrics;
    state.patches = res.accepted_patches || [];
    state.rejectedCandidates = res.rejected_candidates || [];
    state.afterGraph = res.after_graph || null;
    clearFocusState(false);
    if (state.afterGraph) {
      el("view-after").disabled = false;
      state.graphView = "after";
      setSnapshotButtons("after");
    }
    renderAll();
    switchTab("diffs");
    showToast(
      `Patched: ${state.patches.length} accepted, ${res.attack_paths_eliminated} paths eliminated`
    );
  } catch (err) {
    showErrorBanner(formatApiError("Synthesis failed", err));
  } finally {
    btn.disabled = false;
    setSynthesizeLabel("Synthesize Least-Privilege Patch");
  }
}

// ---------- Rendering ----------
function renderAll() {
  renderKPIs();
  renderGraph();
  renderFindings();
  renderDiffs();
  renderFlows();
}

function updateBlastGauge(score) {
  const fill = el("kpi-blast-fill");
  if (!fill) return;
  const num = Number(score);
  if (!Number.isFinite(num)) {
    fill.style.width = "0%";
    fill.className = "blast-fill";
    return;
  }
  const clamped = Math.max(0, Math.min(100, num));
  fill.style.width = `${clamped.toFixed(1)}%`;
  const level = clamped >= 50 ? "high" : clamped >= 15 ? "med" : "low";
  fill.className = `blast-fill ${level}`;
}

function renderKPIs() {
  const m = state.afterMetrics || state.beforeMetrics;
  if (!m) {
    updateBlastGauge(NaN);
    return;
  }

  const score = Number(m.blast_radius_score ?? 0);
  el("kpi-blast-score").textContent = score.toFixed(1);
  updateBlastGauge(score);
  el("kpi-attack-paths").textContent = String(m.total_attack_paths ?? 0);
  el("kpi-crown-jewels").textContent = `${m.reachable_crown_jewels ?? 0} / ${m.total_crown_jewels ?? 0}`;

  const blastDelta = el("kpi-blast-delta");
  const pathsDelta = el("kpi-paths-delta");
  if (state.beforeMetrics && state.afterMetrics) {
    const dScore = state.beforeMetrics.blast_radius_score - state.afterMetrics.blast_radius_score;
    blastDelta.textContent = dScore >= 0 ? `-${dScore.toFixed(1)}` : `+${Math.abs(dScore).toFixed(1)}`;
    blastDelta.className = `delta-tag ${dScore >= 0 ? "good" : "bad"}`;

    const dPaths = state.beforeMetrics.total_attack_paths - state.afterMetrics.total_attack_paths;
    pathsDelta.textContent = dPaths >= 0 ? `-${dPaths}` : `+${Math.abs(dPaths)}`;
    pathsDelta.className = `delta-tag ${dPaths >= 0 ? "good" : "bad"}`;
  } else {
    blastDelta.classList.add("hidden");
    pathsDelta.classList.add("hidden");
  }

  const badge = el("kpi-flows-badge");
  const totalFlows = state.flowResults.length;
  const passed = state.flowResults.filter((f) => f.passed).length;
  if (!totalFlows) {
    badge.textContent = "No Flows Declared";
    badge.className = "status-indicator neutral";
  } else if (passed === totalFlows) {
    badge.textContent = "100% Preserved";
    badge.className = "status-indicator ok";
  } else {
    badge.textContent = `${passed}/${totalFlows} Passed`;
    badge.className = "status-indicator fail";
  }

  el("scan-title").textContent = state.scanName;
  const g = activeGraph();
  if (g) {
    const n = g.nodes.length;
    const e = g.edges.length;
    el("scan-meta").textContent = `${n} ${n === 1 ? "node" : "nodes"} · ${e} ${e === 1 ? "edge" : "edges"} · ${state.graphView}`;
  } else {
    el("scan-meta").textContent = "";
  }
}

function activeGraph() {
  return state.graphView === "after" && state.afterGraph ? state.afterGraph : state.beforeGraph;
}

function classifyColumn(node) {
  if (node.is_crown_jewel) return 3;
  if (node.is_entrypoint || node.cloud === "external" || node.id.startsWith("external:")) return 0;
  if (node.cloud === "k8s" || node.id.startsWith("k8s:")) return 1;
  return 2;
}

function classifyAccent(node) {
  if (node.is_crown_jewel) return "crown-jewel";
  if (node.is_entrypoint || node.cloud === "external" || node.id.startsWith("external:")) {
    return "entrypoint";
  }
  if (node.cloud === "k8s" || node.id.startsWith("k8s:")) return "k8s";
  return "cloud";
}

function shortLabel(id) {
  const parts = String(id || "").split(":");
  const tail = parts.length > 2 ? parts.slice(-2).join(":") : String(id || "");
  return tail.length > 26 ? `${tail.slice(0, 24)}…` : tail;
}

function renderAttributesHtml(attrs) {
  if (!attrs || typeof attrs !== "object") return "";
  const entries = Object.entries(attrs).filter(([, v]) => v !== null && v !== undefined && v !== "");
  if (!entries.length) return "";
  return entries
    .slice(0, 12)
    .map(([key, value]) => {
      const formatted = typeof value === "object" ? JSON.stringify(value) : String(value);
      const clipped = formatted.length > 140 ? `${formatted.slice(0, 138)}…` : formatted;
      return `<div class="inspector-row"><span>${escapeHtml(key)}</span><span class="mono">${escapeHtml(clipped)}</span></div>`;
    })
    .join("");
}

function renderNodeInspector(node, pinned) {
  const inspector = el("inspector");
  const role = node.is_crown_jewel ? "Crown Jewel" : node.is_entrypoint ? "Entrypoint" : "Intermediate";
  inspector.innerHTML = `
    <div class="inspector-head">
      <div class="inspector-title mono">${escapeHtml(node.id)}</div>
      ${pinned ? `<button type="button" class="inspector-close" id="inspector-close-btn" aria-label="Unpin inspector">×</button>` : ""}
    </div>
    <div class="inspector-row"><span>Cloud / Layer</span><span class="mono">${escapeHtml(node.cloud)}</span></div>
    <div class="inspector-row"><span>Node Type</span><span class="mono">${escapeHtml(node.node_type)}</span></div>
    <div class="inspector-row"><span>Role</span><span>${role}</span></div>
    ${pinned ? renderAttributesHtml(node.attributes) : ""}`;
  inspector.classList.toggle("pinned", Boolean(pinned));
  inspector.classList.remove("hidden");
  if (pinned) {
    el("inspector-close-btn")?.addEventListener("click", (e) => {
      e.stopPropagation();
      clearFocusState(true);
    });
  }
}

function renderEdgeInspector(edge) {
  const inspector = el("inspector");
  inspector.innerHTML = `
    <div class="inspector-head">
      <div class="inspector-title">${escapeHtml(edge.edge_type)}</div>
    </div>
    <div class="inspector-row"><span>Risk</span><span class="mono">${escapeHtml(edge.risk || "none")}</span></div>
    <div class="inspector-row"><span>Layer</span><span class="mono">${escapeHtml(edge.layer || "unknown")}</span></div>
    <div class="inspector-row"><span>From</span><span class="mono">${escapeHtml(shortLabel(edge.source))}</span></div>
    <div class="inspector-row"><span>To</span><span class="mono">${escapeHtml(shortLabel(edge.target))}</span></div>
    ${edge.source_ref ? `<div class="inspector-row"><span>Ref</span><span class="mono">${escapeHtml(edge.source_ref)}</span></div>` : ""}`;
  inspector.classList.remove("pinned");
  inspector.classList.remove("hidden");
}

function hideInspector() {
  const inspector = el("inspector");
  if (!inspector) return;
  inspector.classList.remove("pinned");
  inspector.classList.add("hidden");
}

function updateClearFocusChip() {
  const chip = el("clear-focus-btn");
  const label = el("clear-focus-label");
  if (!chip || !label) return;
  if (state.focusedPathIdx !== null) {
    label.textContent = `Path #${state.focusedPathIdx + 1} focused`;
    chip.classList.remove("hidden");
  } else if (state.focusedFindingIdx !== null) {
    const f = state.sortedFindings[state.focusedFindingIdx];
    const ref = f ? shortLabel(f.resource_ref || f.rule_id) : "finding";
    label.textContent = `Finding: ${ref}`;
    chip.classList.remove("hidden");
  } else if (state.pinnedNodeId !== null) {
    label.textContent = `Node: ${shortLabel(state.pinnedNodeId)}`;
    chip.classList.remove("hidden");
  } else {
    chip.classList.add("hidden");
  }
}

function syncDrawerSelectionClasses() {
  document.querySelectorAll(".path-card").forEach((card) => {
    const idx = Number(card.dataset.pathIdx);
    card.classList.toggle("active", state.focusedPathIdx === idx);
  });
  document.querySelectorAll("tr.finding-row").forEach((row) => {
    const idx = Number(row.dataset.findingIdx);
    row.classList.toggle("active", state.focusedFindingIdx === idx);
  });
}

function clearFocusState(rerender = true) {
  state.pinnedNodeId = null;
  state.focusedPathIdx = null;
  state.focusedFindingIdx = null;
  state.focusedFindingNodes = [];
  state.hoverTarget = null;
  updateClearFocusChip();
  syncDrawerSelectionClasses();
  hideInspector();
  if (rerender) {
    applyGraphFocus();
  }
}

function applyGraphFocus() {
  const viewport = el("graph-viewport");
  if (!viewport) return;

  const nodeGroups = viewport.querySelectorAll(".node-group");
  const edgeLines = viewport.querySelectorAll(".edge-line");

  let focusNodes = null;
  let focusEdges = null;
  let exactEdgesOnly = false;

  if (state.focusedPathIdx !== null) {
    const path = activeGraph()?.attack_paths?.[state.focusedPathIdx];
    if (path && Array.isArray(path.nodes)) {
      focusNodes = new Set(path.nodes);
      focusEdges = new Set();
      for (let i = 0; i < path.nodes.length - 1; i++) {
        focusEdges.add(`${path.nodes[i]}->${path.nodes[i + 1]}`);
      }
      exactEdgesOnly = true;
    }
  } else if (state.focusedFindingIdx !== null) {
    if (state.focusedFindingNodes.length) {
      focusNodes = new Set(state.focusedFindingNodes);
      focusEdges = new Set();
      for (const e of state.edgeList) {
        if (focusNodes.has(e.source) || focusNodes.has(e.target)) {
          focusEdges.add(`${e.source}->${e.target}`);
          focusNodes.add(e.source);
          focusNodes.add(e.target);
        }
      }
      exactEdgesOnly = true;
    }
  } else if (state.pinnedNodeId !== null) {
    focusNodes = new Set([state.pinnedNodeId]);
    focusEdges = new Set();
    for (const e of state.edgeList) {
      if (e.source === state.pinnedNodeId || e.target === state.pinnedNodeId) {
        focusEdges.add(`${e.source}->${e.target}`);
        focusNodes.add(e.source);
        focusNodes.add(e.target);
      }
    }
    exactEdgesOnly = true;
  } else if (state.hoverTarget) {
    focusNodes = new Set();
    focusEdges = new Set();
    if (state.hoverTarget.kind === "node") {
      const id = state.hoverTarget.id;
      focusNodes.add(id);
      for (const e of state.edgeList) {
        if (e.source === id || e.target === id) {
          focusEdges.add(`${e.source}->${e.target}`);
          focusNodes.add(e.source);
          focusNodes.add(e.target);
        }
      }
    } else if (state.hoverTarget.kind === "edge") {
      const { source, target } = state.hoverTarget;
      focusNodes.add(source);
      focusNodes.add(target);
      focusEdges.add(`${source}->${target}`);
    }
    exactEdgesOnly = true;
  }

  const hasFocus = Boolean(focusNodes && focusNodes.size);

  nodeGroups.forEach((g) => {
    const id = g.dataset.id;
    const isPinned = state.pinnedNodeId === id;
    g.classList.toggle("pinned", isPinned);
    if (!hasFocus) {
      g.classList.remove("dimmed", "focused");
      return;
    }
    const isHit = focusNodes.has(id);
    g.classList.toggle("focused", isHit);
    g.classList.toggle("dimmed", !isHit);
  });

  edgeLines.forEach((line) => {
    if (!hasFocus) {
      line.classList.remove("dimmed", "focused");
      return;
    }
    const key = line.dataset.edgeKey;
    const isHit = exactEdgesOnly
      ? focusEdges.has(key)
      : focusNodes.has(line.dataset.src) && focusNodes.has(line.dataset.dst);
    line.classList.toggle("focused", isHit);
    line.classList.toggle("dimmed", !isHit);
  });
}

function buildEdgePath(a, b, nodeW) {
  if (b.x === a.x) {
    const x1 = a.x + nodeW;
    const y1 = a.cy;
    const x2 = b.x + nodeW;
    const y2 = b.cy;
    const bend = x1 + Math.max(40, Math.min(84, Math.abs(y2 - y1) * 0.45));
    return `M ${x1} ${y1} C ${bend} ${y1}, ${bend} ${y2}, ${x2} ${y2}`;
  }
  if (b.x < a.x) {
    const x1 = a.x;
    const y1 = a.cy;
    const x2 = b.x + nodeW;
    const y2 = b.cy;
    const midX = (x1 + x2) / 2;
    return `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
  }
  const x1 = a.x + nodeW;
  const y1 = a.cy;
  const x2 = b.x;
  const y2 = b.cy;
  const midX = (x1 + x2) / 2;
  return `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
}

function renderGraph() {
  const viewport = el("graph-viewport");
  const empty = el("graph-empty");
  const graph = activeGraph();
  state.nodePositions = new Map();
  state.nodeMap = new Map();
  state.edgeList = [];

  if (!graph || !graph.nodes.length) {
    viewport.innerHTML = "";
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  const attackEdgeSet = new Set();
  const attackNodeSet = new Set();
  for (const p of graph.attack_paths || []) {
    for (let i = 0; i < p.nodes.length; i++) {
      attackNodeSet.add(p.nodes[i]);
      if (i < p.nodes.length - 1) {
        attackEdgeSet.add(`${p.nodes[i]}->${p.nodes[i + 1]}`);
      }
    }
  }

  const colNames = ["External", "Kubernetes", "Cloud IAM & Net", "Crown Jewels"];
  const cols = [[], [], [], []];
  for (const node of graph.nodes) {
    cols[classifyColumn(node)].push(node);
    state.nodeMap.set(node.id, node);
  }
  state.edgeList = graph.edges || [];

  const colX = [24, 304, 584, 864];
  const nodeW = 208;
  const nodeH = 48;
  const gapY = 20;
  const lanePadX = 14;
  const laneW = nodeW + lanePadX * 2;
  const nodeStartY = 50;
  const maxRows = Math.max(1, ...cols.map((c) => c.length));
  const laneH = Math.max(220, nodeStartY + maxRows * nodeH + Math.max(0, maxRows - 1) * gapY + 22);

  let html = "";

  // Swimlane backgrounds, headers & hairlines
  colNames.forEach((label, idx) => {
    const x = colX[idx];
    const laneX = x - lanePadX;
    html += `<rect class="swimlane-bg" x="${laneX}" y="0" width="${laneW}" height="${laneH}" rx="10" />`;
    html += `<text class="layer-header" x="${x}" y="22">${label}</text>`;
    html += `<text class="layer-count" x="${x + nodeW}" y="22" text-anchor="end">${cols[idx].length}</text>`;
    html += `<line class="swimlane-sep" x1="${laneX}" y1="34" x2="${laneX + laneW}" y2="34" />`;
    cols[idx].forEach((n, row) => {
      const y = nodeStartY + row * (nodeH + gapY);
      state.nodePositions.set(n.id, { x, y, cx: x + nodeW / 2, cy: y + nodeH / 2, node: n });
    });
  });

  // Edges + invisible wide hit targets
  state.edgeList.forEach((e, idx) => {
    const a = state.nodePositions.get(e.source);
    const b = state.nodePositions.get(e.target);
    if (!a || !b) return;
    const edgeKey = `${e.source}->${e.target}`;
    const isAttack = attackEdgeSet.has(edgeKey);
    const d = buildEdgePath(a, b, nodeW);
    html += `<path class="edge-line ${isAttack ? "attack" : ""}" d="${d}" marker-end="url(#${isAttack ? "arrow-attack" : "arrow-normal"})" data-edge-idx="${idx}" data-edge-key="${escapeHtml(edgeKey)}" data-src="${escapeHtml(e.source)}" data-dst="${escapeHtml(e.target)}" />`;
    html += `<path class="edge-hit" d="${d}" fill="none" stroke="transparent" stroke-width="12" data-edge-idx="${idx}" data-edge-key="${escapeHtml(edgeKey)}" data-src="${escapeHtml(e.source)}" data-dst="${escapeHtml(e.target)}" />`;
  });

  // Nodes with left semantic accent bar
  for (const [id, info] of state.nodePositions.entries()) {
    const n = info.node;
    const accent = classifyAccent(n);
    const cls = [
      "node-group",
      accent,
      n.is_entrypoint ? "entrypoint" : "",
      n.is_crown_jewel ? "crown-jewel" : "",
      attackNodeSet.has(id) ? "attack-node" : "",
    ]
      .filter(Boolean)
      .join(" ");
    html += `
      <g class="${cls}" transform="translate(${info.x}, ${info.y})" data-id="${escapeHtml(id)}">
        <rect class="node-box" width="${nodeW}" height="${nodeH}" rx="8" />
        <rect class="node-accent" x="0" y="7" width="3" height="${nodeH - 14}" rx="1.5" />
        <text class="node-label" x="13" y="21">${escapeHtml(shortLabel(id))}</text>
        <text class="node-sub" x="13" y="37">${escapeHtml(n.cloud)} · ${escapeHtml(n.node_type)}</text>
      </g>`;
  }

  viewport.innerHTML = html;
  resetView();
  applyGraphFocus();

  // Node hover & click-to-pin
  viewport.querySelectorAll(".node-group").forEach((g) => {
    const nodeId = g.dataset.id;
    const node = state.nodeMap.get(nodeId);
    if (!node) return;
    g.addEventListener("mouseenter", () => {
      if (state.pinnedNodeId === null) {
        renderNodeInspector(node, false);
        if (state.focusedPathIdx === null && state.focusedFindingIdx === null) {
          state.hoverTarget = { kind: "node", id: nodeId };
          applyGraphFocus();
        }
      }
    });
    g.addEventListener("mouseleave", () => {
      if (state.pinnedNodeId === null) {
        hideInspector();
        if (state.hoverTarget?.kind === "node") {
          state.hoverTarget = null;
          applyGraphFocus();
        }
      }
    });
    g.addEventListener("click", (e) => {
      if (state.dragMoved) return;
      e.stopPropagation();
      if (state.pinnedNodeId === nodeId) {
        clearFocusState(true);
        return;
      }
      state.focusedPathIdx = null;
      state.focusedFindingIdx = null;
      state.focusedFindingNodes = [];
      state.pinnedNodeId = nodeId;
      state.hoverTarget = null;
      updateClearFocusChip();
      syncDrawerSelectionClasses();
      renderNodeInspector(node, true);
      applyGraphFocus();
    });
  });

  // Edge hit-target hover
  viewport.querySelectorAll(".edge-hit").forEach((hit) => {
    const edge = state.edgeList[Number(hit.dataset.edgeIdx)];
    if (!edge) return;
    hit.addEventListener("mouseenter", () => {
      if (state.pinnedNodeId === null) {
        renderEdgeInspector(edge);
        if (state.focusedPathIdx === null && state.focusedFindingIdx === null) {
          state.hoverTarget = {
            kind: "edge",
            source: edge.source,
            target: edge.target,
          };
          applyGraphFocus();
        }
      }
    });
    hit.addEventListener("mouseleave", () => {
      if (state.pinnedNodeId === null) {
        hideInspector();
        if (state.hoverTarget?.kind === "edge") {
          state.hoverTarget = null;
          applyGraphFocus();
        }
      }
    });
  });
}

function updateZoomReadout() {
  const btn = el("zoom-reset");
  if (!btn) return;
  btn.textContent = state.isFit ? "Fit" : `${Math.round(state.zoom * 100)}%`;
}

function applyTransform() {
  el("graph-viewport").setAttribute(
    "transform",
    `translate(${state.pan.x}, ${state.pan.y}) scale(${state.zoom})`
  );
  updateZoomReadout();
}

function cancelPanAnimation() {
  if (state.panAnimFrame) {
    cancelAnimationFrame(state.panAnimFrame);
    state.panAnimFrame = 0;
  }
}

function animatePanZoom(targetPan, targetZoom) {
  cancelPanAnimation();
  if (prefersReducedMotion()) {
    state.pan = { ...targetPan };
    state.zoom = targetZoom;
    applyTransform();
    return;
  }
  const startPan = { ...state.pan };
  const startZoom = state.zoom;
  const startTime = performance.now();
  const duration = 220;
  const step = (now) => {
    const t = Math.min(1, (now - startTime) / duration);
    const ease = 1 - (1 - t) * (1 - t) * (1 - t);
    state.pan = {
      x: startPan.x + (targetPan.x - startPan.x) * ease,
      y: startPan.y + (targetPan.y - startPan.y) * ease,
    };
    state.zoom = startZoom + (targetZoom - startZoom) * ease;
    applyTransform();
    if (t < 1) {
      state.panAnimFrame = requestAnimationFrame(step);
    } else {
      state.panAnimFrame = 0;
    }
  };
  state.panAnimFrame = requestAnimationFrame(step);
}

function focusNodesInView(nodeIds) {
  const svg = el("policy-graph");
  if (!svg || !nodeIds || !nodeIds.length) return;
  const rect = svg.getBoundingClientRect();
  if (rect.width < 40 || rect.height < 40) return;

  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  let count = 0;
  for (const id of nodeIds) {
    const pos = state.nodePositions.get(id);
    if (!pos) continue;
    minX = Math.min(minX, pos.x);
    minY = Math.min(minY, pos.y);
    maxX = Math.max(maxX, pos.x + 208);
    maxY = Math.max(maxY, pos.y + 48);
    count += 1;
  }
  if (!count) return;

  const pad = 56;
  const bw = Math.max(1, maxX - minX);
  const bh = Math.max(1, maxY - minY);
  const targetZoom = Number(
    Math.min(1.15, Math.max(ZOOM_MIN, Math.min((rect.width - pad * 2) / bw, (rect.height - pad * 2) / bh))).toFixed(3)
  );
  const centerX = (minX + maxX) / 2;
  const centerY = (minY + maxY) / 2;
  const targetPan = {
    x: rect.width / 2 - centerX * targetZoom,
    y: rect.height / 2 - centerY * targetZoom,
  };
  state.isFit = false;
  state.userTransformed = true;
  animatePanZoom(targetPan, targetZoom);
}

function zoomAtPoint(factor, clientX, clientY) {
  const svg = el("policy-graph");
  if (!svg) return;
  cancelPanAnimation();
  const rect = svg.getBoundingClientRect();
  const mx = clientX - rect.left;
  const my = clientY - rect.top;
  const wx = (mx - state.pan.x) / state.zoom;
  const wy = (my - state.pan.y) / state.zoom;
  const nextZoom = Number(Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, state.zoom * factor)).toFixed(3));
  state.zoom = nextZoom;
  state.pan = {
    x: mx - wx * nextZoom,
    y: my - wy * nextZoom,
  };
  state.isFit = false;
  state.userTransformed = true;
  applyTransform();
}

function zoomCenter(factor) {
  const svg = el("policy-graph");
  if (!svg) return;
  const rect = svg.getBoundingClientRect();
  zoomAtPoint(factor, rect.left + rect.width / 2, rect.top + rect.height / 2);
}

function resetView() {
  cancelPanAnimation();
  state.userTransformed = false;
  const svg = el("policy-graph");
  const viewport = el("graph-viewport");
  if (svg && viewport && viewport.children.length) {
    try {
      const rect = svg.getBoundingClientRect();
      const bbox = viewport.getBBox();
      if (rect.width > 40 && rect.height > 40 && bbox.width > 0 && bbox.height > 0) {
        const padX = 24;
        const padTop = 20;
        const padBottom = 52;
        const availW = Math.max(40, rect.width - padX * 2);
        const availH = Math.max(40, rect.height - padTop - padBottom);
        const scaleX = availW / bbox.width;
        const scaleY = availH / bbox.height;
        const zoom = Math.min(1.0, Math.max(0.35, Math.min(scaleX, scaleY)));
        state.zoom = Number(zoom.toFixed(3));
        const contentW = bbox.width * state.zoom;
        const contentH = bbox.height * state.zoom;
        const x =
          contentW < availW
            ? Math.round((rect.width - contentW) / 2 - bbox.x * state.zoom)
            : Math.round(padX - bbox.x * state.zoom);
        const y = Math.round(padTop + Math.max(0, (availH - contentH) / 2) - bbox.y * state.zoom);
        state.pan = { x, y };
        state.isFit = true;
        applyTransform();
        return;
      }
    } catch {
      // Fallback to default pan/zoom if SVG is hidden or detached.
    }
  }
  state.pan = { x: 24, y: 20 };
  state.zoom = 0.96;
  state.isFit = true;
  applyTransform();
}

function matchFindingNodes(finding) {
  const ref = String(finding?.resource_ref || "").trim();
  if (!ref) return [];
  const refLower = ref.toLowerCase();
  const tail = refLower.split("/").pop().split(".").pop();
  const exact = [];
  const partial = [];
  for (const id of state.nodeMap.keys()) {
    const idLower = id.toLowerCase();
    if (idLower === refLower) {
      exact.push(id);
    } else if (idLower.includes(refLower) || refLower.includes(idLower)) {
      partial.push(id);
    } else if (tail && tail.length >= 4 && idLower.includes(tail)) {
      partial.push(id);
    }
  }
  return exact.length ? exact : partial;
}

function togglePathFocus(idx) {
  const paths = activeGraph()?.attack_paths || [];
  const path = paths[idx];
  if (!path) return;
  if (state.focusedPathIdx === idx) {
    clearFocusState(true);
    return;
  }
  state.pinnedNodeId = null;
  state.focusedFindingIdx = null;
  state.focusedFindingNodes = [];
  state.hoverTarget = null;
  state.focusedPathIdx = idx;
  hideInspector();
  updateClearFocusChip();
  syncDrawerSelectionClasses();
  applyGraphFocus();
  focusNodesInView(path.nodes || []);
}

function toggleFindingFocus(idx) {
  const finding = state.sortedFindings[idx];
  if (!finding) return;
  if (state.focusedFindingIdx === idx) {
    clearFocusState(true);
    return;
  }
  const matched = matchFindingNodes(finding);
  state.pinnedNodeId = null;
  state.focusedPathIdx = null;
  state.hoverTarget = null;
  state.focusedFindingIdx = idx;
  state.focusedFindingNodes = matched;
  hideInspector();
  updateClearFocusChip();
  syncDrawerSelectionClasses();
  applyGraphFocus();
  if (matched.length) {
    focusNodesInView(matched);
  } else {
    showToast(`No graph node directly matches ${finding.resource_ref}`);
  }
}

function renderFindings() {
  const paths = activeGraph()?.attack_paths || [];
  el("count-findings").textContent = String(state.findings.length + paths.length);
  const sorted = [...state.findings].sort((a, b) => {
    const diff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
    return state.sortDesc ? diff : -diff;
  });
  state.sortedFindings = sorted;

  const tbody = el("findings-tbody");
  tbody.innerHTML = sorted.length
    ? sorted
        .map(
          (f, idx) => `
          <tr class="finding-row ${state.focusedFindingIdx === idx ? "active" : ""}" data-finding-idx="${idx}" tabindex="0">
            <td><span class="sev ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
            <td class="mono">${escapeHtml(f.rule_id)}</td>
            <td>${escapeHtml(f.layer)}</td>
            <td class="mono">${escapeHtml(f.resource_ref)}</td>
            <td>${escapeHtml(f.title)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="empty-cell">No security findings in this scan.</td></tr>`;

  tbody.querySelectorAll("tr.finding-row").forEach((row) => {
    const idx = Number(row.dataset.findingIdx);
    row.addEventListener("click", () => toggleFindingFocus(idx));
    row.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggleFindingFocus(idx);
      }
    });
  });

  const pathsEl = el("paths-list");
  pathsEl.innerHTML = paths.length
    ? paths
        .map((p, idx) => {
          const hops = Number(p.hop_count ?? 0);
          return `
          <div class="path-card ${state.focusedPathIdx === idx ? "active" : ""}" data-path-idx="${idx}" role="button" tabindex="0">
            <div class="path-meta mono">
              <span>#${idx + 1} · ${hops} ${hops === 1 ? "hop" : "hops"} · ${escapeHtml((p.layers_crossed || []).join(" → "))}</span>
              <span>risk ${Number(p.risk_score ?? 0).toFixed(1)}</span>
            </div>
            <div class="path-crumbs mono">${p.nodes.map((n) => escapeHtml(shortLabel(n))).join('<span class="path-arrow">→</span>')}</div>
          </div>`;
        })
        .join("")
    : `<div class="empty-hint">Zero attack paths reachable in current view.</div>`;

  pathsEl.querySelectorAll(".path-card").forEach((card) => {
    const idx = Number(card.dataset.pathIdx);
    card.addEventListener("click", () => togglePathFocus(idx));
    card.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        togglePathFocus(idx);
      }
    });
  });
}

function parseUnifiedDiffLines(diffText) {
  const rawLines = String(diffText || "").split("\n");
  if (rawLines.length && rawLines[rawLines.length - 1] === "") rawLines.pop();
  let added = 0;
  let removed = 0;
  let oldNum = 0;
  let newNum = 0;
  const hunkRe = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

  const rendered = rawLines.map((line) => {
    let cls = "";
    let gutter = "";
    if (line.startsWith("@@")) {
      cls = "hunk";
      const match = hunkRe.exec(line);
      if (match) {
        oldNum = Number(match[1]);
        newNum = Number(match[2]);
      }
      gutter = "···";
    } else if (line.startsWith("+") && !line.startsWith("+++")) {
      cls = "add";
      added += 1;
      gutter = newNum ? String(newNum++) : "+";
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      cls = "del";
      removed += 1;
      gutter = oldNum ? String(oldNum++) : "-";
    } else if (line.startsWith("---") || line.startsWith("+++")) {
      cls = "meta";
      gutter = "";
    } else {
      gutter = newNum ? String(newNum++) : "";
      if (oldNum) oldNum += 1;
    }
    return `<span class="diff-line ${cls}"><span class="diff-gutter">${escapeHtml(gutter)}</span><span>${escapeHtml(line)}</span></span>`;
  });

  return { added, removed, html: rendered.join("") };
}

function parseRejectedCandidate(entry) {
  if (entry && typeof entry === "object") {
    return {
      file_path: String(entry.file_path || ""),
      patch_kind: String(entry.patch_kind || "candidate"),
      reason: String(entry.reason || JSON.stringify(entry)),
    };
  }
  const text = String(entry ?? "");
  const m = /^REJECTED\s+\[([^\]]+)\]\s+([^:]+):\s*(.+)$/.exec(text);
  if (m) {
    return { patch_kind: m[1].trim(), file_path: m[2].trim(), reason: m[3].trim() };
  }
  return { patch_kind: "backtracked", file_path: "", reason: text };
}

async function copyText(text) {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback.
    }
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

function renderDiffs() {
  el("count-diffs").textContent = String(state.patches.length);
  const container = el("diffs-container");
  const rejected = state.rejectedCandidates || [];

  const acceptedHtml = state.patches.length
    ? state.patches
        .map((p, idx) => {
          const parsed = parseUnifiedDiffLines(p.unified_diff || "");
          return `
        <div class="diff-block">
          <div class="diff-header">
            <span class="mono">${escapeHtml(p.file_path)} <span style="color:var(--text-subtle);font-weight:400;">· ${escapeHtml(p.patch_kind)}</span></span>
            <span style="display:inline-flex;align-items:center;gap:10px;">
              <span class="diff-stats"><span class="stat-add">+${parsed.added}</span><span class="stat-del">-${parsed.removed}</span></span>
              <button class="copy-diff-btn" type="button" data-patch-idx="${idx}">Copy Diff</button>
            </span>
          </div>
          <div class="diff-rationale">${escapeHtml(p.rationale)}</div>
          <pre class="diff-code mono">${parsed.html}</pre>
        </div>`;
        })
        .join("")
    : `<div class="empty-hint">Run "Synthesize Least-Privilege Patch" to inspect verified unified HCL / YAML diffs.</div>`;

  const rejectedHtml = rejected.length
    ? `
      <details class="rejected-details">
        <summary>Backtracked candidates (${rejected.length}) — zero-regression verification</summary>
        <div class="rejected-list">
          ${rejected
            .map((entry) => {
              const r = parseRejectedCandidate(entry);
              return `
                <div class="rejected-row">
                  <span class="mono" style="color:var(--text);font-weight:500;">${escapeHtml(r.patch_kind)}</span>${r.file_path ? ` <span class="mono" style="color:var(--text-muted);">${escapeHtml(r.file_path)}</span>` : ""}: ${escapeHtml(r.reason)}
                </div>`;
            })
            .join("")}
        </div>
      </details>`
    : "";

  container.innerHTML = acceptedHtml + rejectedHtml;

  container.querySelectorAll(".copy-diff-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const patch = state.patches[Number(btn.dataset.patchIdx)];
      if (!patch) return;
      const ok = await copyText(patch.unified_diff || "");
      btn.textContent = ok ? "Copied" : "Failed";
      btn.classList.toggle("copied", ok);
      clearTimeout(btn._copyTimer);
      btn._copyTimer = setTimeout(() => {
        btn.textContent = "Copy Diff";
        btn.classList.remove("copied");
      }, 1800);
    });
  });
}

function renderFlows() {
  el("count-flows").textContent = String(state.flowResults.length);
  const tbody = el("flows-tbody");
  tbody.innerHTML = state.flowResults.length
    ? state.flowResults
        .map(
          (f) => `
          <tr>
            <td><span class="status-indicator ${f.passed ? "ok" : "fail"}">${f.passed ? "PASS" : "FAIL"}</span></td>
            <td class="mono">${escapeHtml(f.flow_id)}</td>
            <td class="mono">${escapeHtml(f.flow_type)}</td>
            <td class="mono">${escapeHtml(f.source)} → ${escapeHtml(f.target)}</td>
            <td>${escapeHtml(f.reason)}${f.matched_path?.length ? `<div class="flow-path mono">${f.matched_path.map(escapeHtml).join(" → ")}</div>` : ""}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="empty-cell">No expected flows declared for this scan.</td></tr>`;
}

// ---------- Accessible Tabs ----------
function switchTab(name, { focus = false } = {}) {
  document.querySelectorAll('[role="tab"]').forEach((btn) => {
    const active = btn.dataset.tab === name;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
    btn.tabIndex = active ? 0 : -1;
    if (active && focus) btn.focus();
  });
  document.querySelectorAll('[role="tabpanel"]').forEach((pane) => {
    const active = pane.id === `tab-${name}`;
    pane.classList.toggle("active", active);
    pane.hidden = active ? false : "until-found";
  });
}

function initTabs() {
  const tablist = document.querySelector(".drawer-tabs");
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));

  tabs.forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll('[role="tabpanel"]').forEach((pane) => {
    pane.addEventListener("beforematch", () => {
      const name = pane.id.replace(/^tab-/, "");
      const workspace = el("workspace");
      if (workspace?.classList.contains("drawer-collapsed")) {
        workspace.classList.remove("drawer-collapsed");
        el("drawer-toggle")?.setAttribute("aria-expanded", "true");
      }
      switchTab(name);
    });
  });

  tablist?.addEventListener("keydown", (e) => {
    const currentIdx = tabs.indexOf(document.activeElement);
    if (currentIdx === -1) return;
    let nextIdx = -1;
    if (e.key === "ArrowRight") nextIdx = (currentIdx + 1) % tabs.length;
    else if (e.key === "ArrowLeft") nextIdx = (currentIdx - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = tabs.length - 1;
    if (nextIdx !== -1) {
      e.preventDefault();
      switchTab(tabs[nextIdx].dataset.tab, { focus: true });
    }
  });
}

// ---------- Resizable & Collapsible Drawer ----------
function clampDrawerHeight(px) {
  const workspace = el("workspace");
  const maxPx = Math.max(DRAWER_MIN_PX, Math.round(workspace.getBoundingClientRect().height * DRAWER_MAX_RATIO));
  return Math.max(DRAWER_MIN_PX, Math.min(maxPx, Math.round(px)));
}

function setDrawerHeight(px) {
  const workspace = el("workspace");
  const clamped = clampDrawerHeight(px);
  workspace.style.setProperty("--drawer-height", `${clamped}px`);
}

function initDrawer() {
  const workspace = el("workspace");
  const resizer = el("drawer-resizer");
  const toggleBtn = el("drawer-toggle");

  toggleBtn?.addEventListener("click", () => {
    const collapsed = workspace.classList.toggle("drawer-collapsed");
    toggleBtn.setAttribute("aria-expanded", String(!collapsed));
  });

  if (!resizer) return;
  let resizing = false;

  resizer.addEventListener("pointerdown", (e) => {
    resizing = true;
    resizer.setPointerCapture?.(e.pointerId);
    resizer.classList.add("dragging");
    document.body.style.userSelect = "none";
  });

  resizer.addEventListener("pointermove", (e) => {
    if (!resizing) return;
    if (workspace.classList.contains("drawer-collapsed")) {
      workspace.classList.remove("drawer-collapsed");
      toggleBtn?.setAttribute("aria-expanded", "true");
    }
    const wsRect = workspace.getBoundingClientRect();
    setDrawerHeight(wsRect.bottom - e.clientY);
  });

  const endResize = (e) => {
    if (!resizing) return;
    resizing = false;
    resizer.releasePointerCapture?.(e.pointerId);
    resizer.classList.remove("dragging");
    document.body.style.userSelect = "";
  };
  resizer.addEventListener("pointerup", endResize);
  resizer.addEventListener("pointercancel", endResize);

  resizer.addEventListener("keydown", (e) => {
    const drawer = el("drawer");
    const current = drawer ? drawer.getBoundingClientRect().height : 260;
    const maxPx = Math.round(workspace.getBoundingClientRect().height * DRAWER_MAX_RATIO);
    if (e.key === "ArrowUp") {
      e.preventDefault();
      workspace.classList.remove("drawer-collapsed");
      toggleBtn?.setAttribute("aria-expanded", "true");
      setDrawerHeight(current + DRAWER_KEY_STEP);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setDrawerHeight(current - DRAWER_KEY_STEP);
    } else if (e.key === "Home") {
      e.preventDefault();
      setDrawerHeight(DRAWER_MIN_PX);
    } else if (e.key === "End") {
      e.preventDefault();
      workspace.classList.remove("drawer-collapsed");
      toggleBtn?.setAttribute("aria-expanded", "true");
      setDrawerHeight(maxPx);
    }
  });
}

// ---------- Native <dialog> Top-Layer Exit Animation ----------
function canTransitionDisplay() {
  return (
    typeof CSS !== "undefined" &&
    typeof CSS.supports === "function" &&
    CSS.supports("transition-behavior", "allow-discrete")
  );
}

function supportsTopLayerExit() {
  return (
    canTransitionDisplay() &&
    typeof CSS !== "undefined" &&
    typeof CSS.supports === "function" &&
    CSS.supports("overlay", "auto")
  );
}

function closeTopLayer(dialog) {
  if (!dialog || !dialog.open) return;
  if (dialog.dataset.closing === "true") return;
  if (!supportsTopLayerExit()) {
    dialog.close();
    return;
  }
  dialog.dataset.closing = "true";
  const anims = typeof dialog.getAnimations === "function" ? dialog.getAnimations({ subtree: true }) : [];
  if (!anims.length) {
    delete dialog.dataset.closing;
    dialog.close();
    return;
  }
  const finish = () => {
    if (dialog.dataset.closing !== "true") return;
    delete dialog.dataset.closing;
    if (dialog.open) dialog.close();
  };
  const timer = setTimeout(finish, 350);
  Promise.allSettled(anims.map((a) => a.finished)).finally(() => {
    clearTimeout(timer);
    finish();
  });
}

function initCustomModal() {
  const modal = el("custom-modal");
  const modalError = el("custom-modal-error");
  const submitBtn = el("submit-custom-modal");
  let isSubmittingCustom = false;

  const setModalError = (msg) => {
    if (!msg) {
      modalError.textContent = "";
      modalError.classList.add("hidden");
      return;
    }
    modalError.textContent = msg;
    modalError.classList.remove("hidden");
  };

  const openModal = () => {
    setModalError("");
    submitBtn.disabled = false;
    submitBtn.textContent = "Scan Bundle";
    delete modal.dataset.closing;
    modal.showModal();
  };

  const attemptClose = () => {
    if (isSubmittingCustom) return;
    closeTopLayer(modal);
  };

  el("open-custom-modal").addEventListener("click", openModal);
  el("close-custom-modal").addEventListener("click", attemptClose);
  el("cancel-custom-modal").addEventListener("click", attemptClose);

  modal.addEventListener("cancel", (e) => {
    e.preventDefault();
    attemptClose();
  });

  modal.addEventListener("close", () => {
    delete modal.dataset.closing;
    setModalError("");
  });

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    let pointerDownOutside = false;
    const isOutside = (e) => {
      const r = modal.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    modal.addEventListener("pointerdown", (e) => {
      pointerDownOutside = modal.open && isOutside(e);
    });
    modal.addEventListener("pointerup", (e) => {
      if (pointerDownOutside && modal.open && isOutside(e)) {
        attemptClose();
      }
      pointerDownOutside = false;
    });
  }

  el("load-sample-bundle").addEventListener("click", () => {
    el("bundle-name").value = SAMPLE_BUNDLE.name;
    el("bundle-tf").value = SAMPLE_BUNDLE.tf;
    el("bundle-k8s").value = SAMPLE_BUNDLE.k8s;
    el("bundle-flows").value = SAMPLE_BUNDLE.flows;
    setModalError("");
    showToast("Loaded sample AWS + K8s bundle");
  });

  el("bundle-file-input").addEventListener("change", async (e) => {
    const fileList = Array.from(e.target.files || []);
    if (!fileList.length) return;
    const tfParts = [];
    const k8sParts = [];
    const flowParts = [];
    const loadedNames = [];

    for (const file of fileList) {
      try {
        const text = await file.text();
        const lower = file.name.toLowerCase();
        if (lower.includes("expected_flows")) {
          flowParts.push(text.trim());
        } else if (lower.endsWith(".tf")) {
          tfParts.push(text.trim());
        } else if (lower.endsWith(".yaml") || lower.endsWith(".yml")) {
          k8sParts.push(text.trim());
        }
        loadedNames.push(file.name);
      } catch {
        setModalError(`Failed to read ${file.name}.`);
      }
    }

    if (tfParts.length) el("bundle-tf").value = tfParts.join("\n\n");
    if (k8sParts.length) el("bundle-k8s").value = k8sParts.join("\n---\n");
    if (flowParts.length) el("bundle-flows").value = flowParts.join("\n---\n");
    e.target.value = "";
    if (loadedNames.length) {
      setModalError("");
      showToast(`Imported: ${loadedNames.join(", ")}`);
    }
  });

  el("custom-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (isSubmittingCustom) return;
    const name = el("bundle-name").value.trim() || "custom-bundle";
    const files = {};
    const tf = el("bundle-tf").value.trim();
    const k8s = el("bundle-k8s").value.trim();
    const flows = el("bundle-flows").value.trim();
    if (tf) files["main.tf"] = tf;
    if (k8s) files["k8s.yaml"] = k8s;
    if (flows) files["expected_flows.yaml"] = flows;
    if (!Object.keys(files).length) {
      setModalError("Provide at least one .tf or .yaml file.");
      return;
    }
    setModalError("");
    isSubmittingCustom = true;
    submitBtn.disabled = true;
    submitBtn.textContent = "Scanning…";
    try {
      const result = await runCustomScan(name, files);
      if (result.ok) {
        closeTopLayer(modal);
      } else {
        setModalError(result.error);
      }
    } finally {
      isSubmittingCustom = false;
      submitBtn.disabled = false;
      submitBtn.textContent = "Scan Bundle";
    }
  });
}

// ---------- Events & Keyboard Shortcuts ----------
function switchGraphSnapshot(view) {
  if (view === "after" && !state.afterGraph) return;
  if (!state.beforeGraph) return;
  state.graphView = view;
  setSnapshotButtons(view);
  clearFocusState(false);
  renderKPIs();
  renderGraph();
  renderFindings();
}

function isEditableElement(target) {
  if (!target) return false;
  const tag = target.tagName?.toLowerCase();
  return tag === "input" || tag === "textarea" || tag === "select" || target.isContentEditable;
}

function initEvents() {
  // Search & category filters
  const searchInput = el("scenario-search");
  searchInput?.addEventListener("input", () => {
    state.searchQuery = searchInput.value;
    renderScenarioList();
  });
  searchInput?.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (searchInput.value) {
        e.preventDefault();
        searchInput.value = "";
        state.searchQuery = "";
        renderScenarioList();
      } else {
        searchInput.blur();
      }
    }
  });

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".filter-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-pressed", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-pressed", "true");
      state.filter = btn.dataset.filter;
      renderScenarioList();
    });
  });

  el("sort-severity").addEventListener("click", () => {
    state.sortDesc = !state.sortDesc;
    el("sort-severity").textContent = `Severity ${state.sortDesc ? "↓" : "↑"}`;
    renderFindings();
  });

  el("synthesize-btn").addEventListener("click", runSynthesize);
  el("view-before").addEventListener("click", () => switchGraphSnapshot("before"));
  el("view-after").addEventListener("click", () => switchGraphSnapshot("after"));
  el("clear-focus-btn").addEventListener("click", () => clearFocusState(true));
  el("error-banner-close").addEventListener("click", clearErrorBanner);

  // Pan & cursor-centered zoom
  const svg = el("policy-graph");
  document.querySelector(".canvas-controls")?.addEventListener("mousedown", (e) => {
    e.stopPropagation();
  });

  svg.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    cancelPanAnimation();
    state.dragging = true;
    state.dragMoved = false;
    state.dragOrigin = { x: e.clientX, y: e.clientY };
    state.dragStart = { x: e.clientX - state.pan.x, y: e.clientY - state.pan.y };
  });

  window.addEventListener("mousemove", (e) => {
    if (!state.dragging) return;
    const dx = e.clientX - state.dragOrigin.x;
    const dy = e.clientY - state.dragOrigin.y;
    if (Math.hypot(dx, dy) >= CLICK_DRAG_THRESHOLD) {
      state.dragMoved = true;
    }
    if (state.dragMoved) {
      state.pan = { x: e.clientX - state.dragStart.x, y: e.clientY - state.dragStart.y };
      state.isFit = false;
      state.userTransformed = true;
      applyTransform();
    }
  });

  window.addEventListener("mouseup", () => {
    state.dragging = false;
  });

  svg.addEventListener("click", (e) => {
    if (state.dragMoved) {
      state.dragMoved = false;
      return;
    }
    if (
      !e.target.closest(".node-group") &&
      !e.target.closest(".edge-hit") &&
      !e.target.closest(".edge-line")
    ) {
      clearFocusState(true);
    }
  });

  svg.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
      zoomAtPoint(factor, e.clientX, e.clientY);
    },
    { passive: false }
  );

  el("zoom-in").addEventListener("click", () => zoomCenter(1.18));
  el("zoom-out").addEventListener("click", () => zoomCenter(1 / 1.18));
  el("zoom-reset").addEventListener("click", resetView);

  const stage = el("graph-stage");
  if (stage && typeof ResizeObserver === "function") {
    let resizeRaf = 0;
    const ro = new ResizeObserver(() => {
      if (state.userTransformed || !el("graph-viewport")?.children.length) return;
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      resizeRaf = requestAnimationFrame(() => {
        resizeRaf = 0;
        if (!state.userTransformed) resetView();
      });
    });
    ro.observe(stage);
  }

  // Global keyboard shortcuts
  window.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (el("custom-modal")?.open) return;
    if (isEditableElement(e.target)) return;

    if (e.key === "/") {
      e.preventDefault();
      searchInput?.focus();
      searchInput?.select();
    } else if (e.key === "0") {
      e.preventDefault();
      resetView();
    } else if (e.key === "+" || e.key === "=") {
      e.preventDefault();
      zoomCenter(1.18);
    } else if (e.key === "-") {
      e.preventDefault();
      zoomCenter(1 / 1.18);
    } else if (e.key === "b" || e.key === "B") {
      if (state.beforeGraph) {
        e.preventDefault();
        switchGraphSnapshot("before");
      }
    } else if (e.key === "a" || e.key === "A") {
      if (state.afterGraph) {
        e.preventDefault();
        switchGraphSnapshot("after");
      }
    }
  });
}

// Boot
initTheme();
initTabs();
initDrawer();
initCustomModal();
initEvents();
loadScenarios();
