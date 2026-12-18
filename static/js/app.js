import {
  REVIEWER_DEFS,
  REVIEWER_ICONS,
  escapeHtml,
  formatBytes,
  renderMarkdownSafe,
  sevBadge,
  showToast,
  wireCodeCopyButtons,
} from "./utils.js";
import {
  renderChainsTab,
  renderComplianceTab,
  renderCookiesTab,
  renderExpertTab,
  renderHeadersTab,
  renderReplayTab,
  renderRoadmapTab,
  renderSbomTab,
  renderSeverityDonut,
  renderSimpleTab,
  renderThreatModelTab,
} from "./renderers.js";

let sessionScans = [];
let currentScan = null;
let selectedReportId = null;
let activePage = "overview";
let modalTab = "website";
let newScanTab = "website";
let ovScanTab = "url";
let lastFocusedBeforeModal = null;
let activeEventSource = null;
let attachedFinding = null;
let activeStreamAbort = null;
let ovDonutChart = null;
let ovTrendChart = null;
let ovCategoryChart = null;
let ovSevFilter = "ALL";
let gKeyArmed = false;
let consolePaused = false;
let consoleBuffer = [];
let consolePlainLines = [];
let lastSseEventId = 0;
let isServerlessMode = false;
let maxUploadMb = 10;
let liveScanActive = false;
let liveElapsedTimer = null;
let liveStartedAtMs = 0;
let liveAgentStates = {};
const droppedFiles = {};
const importedScans = {};
const SERVERLESS_STORAGE_KEY = "cph_serverless_scans";
const chatHistories = {};

function isStatelessScan(scanObj) {
  return isServerlessMode || Boolean(scanObj?._imported);
}

function getServerlessScans() {
  try {
    const raw = sessionStorage.getItem(SERVERLESS_STORAGE_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function saveServerlessScan(scan) {
  if (!scan || !scan.scan_id) return;
  const list = getServerlessScans().filter((s) => s.scan_id !== scan.scan_id);
  list.unshift(scan);
  try {
    sessionStorage.setItem(SERVERLESS_STORAGE_KEY, JSON.stringify(list.slice(0, 15)));
  } catch {
    // Ignore storage quota errors
  }
}

function deleteServerlessScan(scanId) {
  const list = getServerlessScans().filter((s) => s.scan_id !== scanId);
  sessionStorage.setItem(SERVERLESS_STORAGE_KEY, JSON.stringify(list));
}

function clearServerlessScans() {
  sessionStorage.removeItem(SERVERLESS_STORAGE_KEY);
}

async function downloadStatelessExport(scanObj, exportKey) {
  const id = scanObj.scan_id;
  const map = {
    "pdf-simple": [`/api/scan/export/pdf?variant=simple`, `cyberpowerhouse-simple-${id}.pdf`],
    "pdf-expert": [`/api/scan/export/pdf?variant=expert`, `cyberpowerhouse-expert-${id}.pdf`],
    json: [`/api/scan/export/json`, `cyberpowerhouse-${id}.json`],
    sarif: [`/api/scan/export/sarif`, `cyberpowerhouse-${id}.sarif`],
    markdown: [`/api/scan/export/markdown`, `cyberpowerhouse-${id}.md`],
    sbom: [`/api/scan/export/sbom`, `cyberpowerhouse-${id}-sbom.json`],
    patch: [`/api/scan/export/patch`, `cyberpowerhouse-${id}.patch`],
  };
  const entry = map[exportKey];
  if (!entry) return;
  const resp = await fetch(entry[0], {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(scanObj),
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ detail: "Export failed" }));
    showToast(err.detail || "Export failed");
    return;
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = entry[1];
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function formatRelativeTime(iso) {
  if (!iso) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

function applyTheme(mode) {
  let effective = mode;
  if (mode === "system") {
    effective = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  document.body.classList.toggle("light-theme", effective === "light");
  const btn = document.getElementById("theme-toggle-btn");
  if (btn) btn.textContent = effective === "light" ? "☾" : "☀";
  localStorage.setItem("cph_theme", mode);
  const sel = document.getElementById("set-theme");
  if (sel) sel.value = mode;
}

function switchPage(page) {
  if (page === "results" && !currentScan) {
    page = "reports";
  }
  activePage = page;
  document.querySelectorAll("main > section").forEach((s) => s.classList.add("hidden"));
  document.getElementById(`page-${page}`)?.classList.remove("hidden");
  document.querySelectorAll(".nav-item[data-page]").forEach((b) => {
    const isRep = (page === "results" || page === "reports") && b.dataset.page === "reports";
    b.classList.toggle("active", b.dataset.page === page || isRep);
  });
  document.getElementById("sidebar")?.classList.remove("open");

  const panel = document.getElementById("analyst-panel");
  if ((page === "results" || page === "live") && window.innerWidth > 768) {
    panel.classList.remove("hidden");
  } else if (page !== "results" && page !== "live") {
    panel.classList.add("hidden");
  }
  if (page === "live") {
    syncLiveIdleBanner();
  }
  updateAnalystChips();
}

function syncLiveIdleBanner() {
  const idleBox = document.getElementById("live-idle-actions");
  if (idleBox) idleBox.classList.toggle("hidden", liveScanActive);
  const openLatest = document.getElementById("live-open-latest-btn");
  if (openLatest) openLatest.classList.toggle("hidden", !currentScan);
}

function wireDropzone(dropzoneId, inputId, chipId, onFileChange) {
  const dz = document.getElementById(dropzoneId);
  const inp = document.getElementById(inputId);
  const chip = document.getElementById(chipId);
  if (!dz || !inp) return;

  const renderChip = (file) => {
    if (!chip) return;
    if (!file) {
      chip.classList.add("hidden");
      chip.innerHTML = "";
      return;
    }
    chip.classList.remove("hidden");
    chip.innerHTML = `<span class="mono">${escapeHtml(file.name)}</span> <span class="muted">(${formatBytes(file.size)})</span> <button type="button" class="dz-clear-btn" style="background:none;border:none;color:var(--sev-critical);cursor:pointer;font-weight:700;padding:0 2px;" aria-label="Remove selected file">×</button>`;
    chip.querySelector(".dz-clear-btn")?.addEventListener("click", (e) => {
      e.stopPropagation();
      delete droppedFiles[inputId];
      inp.value = "";
      renderChip(null);
      if (onFileChange) onFileChange(null);
    });
  };

  const setFile = (file) => {
    if (!file) return;
    droppedFiles[inputId] = file;
    try {
      const dt = new DataTransfer();
      dt.items.add(file);
      inp.files = dt.files;
    } catch {
      // Fallback relies on droppedFiles[inputId]
    }
    renderChip(file);
    if (onFileChange) onFileChange(file);
  };

  dz.addEventListener("click", (e) => {
    if (e.target.closest(".dz-clear-btn")) return;
    inp.click();
  });
  dz.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      inp.click();
    }
  });
  inp.addEventListener("change", () => {
    const file = inp.files?.[0] || null;
    if (file) {
      droppedFiles[inputId] = file;
      renderChip(file);
    } else {
      delete droppedFiles[inputId];
      renderChip(null);
    }
    if (onFileChange) onFileChange(file);
  });

  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    const file = e.dataTransfer?.files?.[0];
    if (file) setFile(file);
  });
}

function getSelectedFile(inputId) {
  const inp = document.getElementById(inputId);
  return inp?.files?.[0] || droppedFiles[inputId] || null;
}

async function refreshStatus() {
  try {
    const resp = await fetch("/api/status");
    const st = await resp.json();
    const verEl = document.getElementById("sec-app-version");
    if (verEl && st.version) verEl.textContent = `v${st.version}`;
    const dot = document.getElementById("sidebar-ai-dot");
    const txt = document.getElementById("sidebar-ai-text");
    const topPill = document.getElementById("topbar-online-pill");
    const topDot = document.getElementById("topbar-online-dot");
    const topLbl = document.getElementById("topbar-online-label");
    const analystBadge = document.getElementById("full-analyst-status-badge");

    if (st.ai_connected) {
      dot.className = "status-dot dot-ok";
      txt.textContent = `${st.ai_provider} · ${st.ai_model}`;
      if (topPill && topDot && topLbl) {
        topPill.classList.remove("is-offline");
        topDot.className = "status-dot dot-ok";
        topLbl.textContent = "Online";
      }
      if (analystBadge) {
        analystBadge.className = "sev sev-Safe";
        analystBadge.textContent = "Online";
      }
      document.getElementById("setup-screen").classList.add("hidden");
      document.getElementById("workspace-body").classList.remove("hidden");
    } else {
      dot.className = "status-dot dot-err";
      txt.textContent = "AI disconnected";
      if (topPill && topDot && topLbl) {
        topPill.classList.add("is-offline");
        topDot.className = "status-dot dot-err";
        topLbl.textContent = "AI Offline";
      }
      if (analystBadge) {
        analystBadge.className = "sev sev-Critical";
        analystBadge.textContent = "Offline";
      }
      document.getElementById("setup-screen").classList.remove("hidden");
      document.getElementById("setup-reason").textContent = st.ai_error || "API key missing or invalid.";
      document.getElementById("workspace-body").classList.add("hidden");
    }

    const aiDet = document.getElementById("set-ai-details");
    if (aiDet) {
      aiDet.innerHTML =
        `<div>Main: <strong>${escapeHtml(st.ai_provider)}</strong> · <code>${escapeHtml(st.ai_model)}</code> (key configured: <strong>${st.key_configured ? "true" : "false"}</strong>)</div>` +
        `<div>Fast model: <code>${escapeHtml(st.ai_model_fast)}</code></div>` +
        `<div>Same-provider fallback: <code>${escapeHtml(st.fallback_model)}</code></div>` +
        `<div>Second provider: <strong>${escapeHtml(st.second_provider)}</strong> · <code>${escapeHtml(st.second_model)}</code> (key configured: <strong>${st.second_key_configured ? "true" : "false"}</strong>)</div>`;
    }
    const useDet = document.getElementById("set-usage-details");
    if (useDet) {
      useDet.innerHTML =
        `<div>Session tokens used: <strong>${(st.session_tokens_used || 0).toLocaleString()}</strong> / ${st.session_token_budget.toLocaleString()}</div>` +
        `<div>Last scan tokens: <strong>${(st.last_scan_tokens || 0).toLocaleString()}</strong> / ${st.scan_token_budget.toLocaleString()}</div>` +
        `<div>Max concurrency: <strong>${st.max_concurrency}</strong></div>`;
    }
    return st.ai_connected;
  } catch {
    return false;
  }
}

async function refreshScansList(selectScanId = null) {
  if (isServerlessMode) {
    const stored = getServerlessScans();
    sessionScans = stored.map((s) => ({
      scan_id: s.scan_id,
      created_at: s.created_at,
      target_label: s.target_label,
      score: s.score,
      grade: s.grade,
      mode: s.mode,
      verified_owner: s.verified_owner,
      findings_count: (s.findings || []).length,
      tokens_used: s.tokens_used || 0,
    }));
  } else {
    const resp = await fetch("/api/scans");
    if (!resp.ok) return;
    const data = await resp.json();
    const serverScans = data.scans || [];
    const importedSummaries = Object.values(importedScans).map((s) => ({
      scan_id: s.scan_id,
      created_at: s.created_at,
      target_label: s.target_label,
      score: s.score,
      grade: s.grade,
      mode: s.mode,
      verified_owner: s.verified_owner,
      findings_count: (s.findings || []).length,
      tokens_used: s.tokens_used || 0,
      _imported: true,
    }));
    sessionScans = [...importedSummaries.filter((im) => !serverScans.some((sv) => sv.scan_id === im.scan_id)), ...serverScans];
  }

  document.getElementById("sidebar-reports-count").textContent = sessionScans.length;
  const sel = document.getElementById("active-target-select");
  if (!sessionScans.length) {
    sel.innerHTML = `<option value="">No scans yet</option>`;
    document.getElementById("topbar-mode-pill").classList.add("hidden");
    currentScan = null;
    selectedReportId = null;
    renderOverviewEmpty();
    renderReportsTable();
    return;
  }

  sel.innerHTML = sessionScans
    .map((s) => `<option value="${escapeHtml(s.scan_id)}">${escapeHtml(s.target_label)} (${escapeHtml(s.grade)})</option>`)
    .join("");

  const targetId = selectScanId || (currentScan && sessionScans.some((s) => s.scan_id === currentScan.scan_id) ? currentScan.scan_id : sessionScans[0].scan_id);
  sel.value = targetId;
  selectedReportId = targetId;
  await loadScanIntoState(targetId);
  renderReportsTable();
}

async function loadScanIntoState(scanId) {
  if (!scanId) return;
  if (importedScans[scanId]) {
    currentScan = importedScans[scanId];
  } else if (isServerlessMode) {
    const found = getServerlessScans().find((s) => s.scan_id === scanId);
    if (!found) return;
    currentScan = found;
  } else {
    const resp = await fetch(`/api/scans/${scanId}`);
    if (!resp.ok) return;
    currentScan = await resp.json();
  }

  const pill = document.getElementById("topbar-mode-pill");
  pill.classList.remove("hidden");
  pill.textContent = currentScan.mode === "code" ? "Code only" : currentScan.mode === "full" ? "Full (Code + Site)" : currentScan.verified_owner ? "Verified owner" : "Passive";

  renderOverviewPopulated(currentScan);
  renderResultsPage(currentScan);
  updateAnalystChips();
  syncLiveIdleBanner();
}

function renderStandbyReviewers() {
  const el = document.getElementById("empty-standby-grid");
  if (!el) return;
  el.innerHTML = REVIEWER_DEFS.map((r) => {
    const ic = REVIEWER_ICONS[r.name] || REVIEWER_ICONS.CodeInspector;
    return `<div class="reviewer-card">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
        <span style="width:28px; height:28px; border-radius:7px; display:inline-flex; align-items:center; justify-content:center; color:${ic.color}; background:${ic.bg}; border:1px solid ${ic.color}33;">${ic.svg}</span>
        <span class="sev sev-Safe" style="font-size:10.5px;">Ready</span>
      </div>
      <div style="font-weight:600; font-size:12.5px;">${escapeHtml(r.display)}</div>
      <div class="muted" style="font-size:11.5px; margin-top:4px;">Standby</div>
    </div>`;
  }).join("");
}

function renderOverviewEmpty() {
  document.getElementById("overview-subline").textContent = "Monitor, analyze, and harden your targets. Start your first scan below.";
  document.getElementById("overview-last-time").textContent = "";
  document.getElementById("overview-empty").classList.remove("hidden");
  document.getElementById("overview-populated").classList.add("hidden");
  renderStandbyReviewers();
}

function renderOverviewPopulated(scan) {
  document.getElementById("overview-empty").classList.add("hidden");
  document.getElementById("overview-populated").classList.remove("hidden");
  const rel = formatRelativeTime(scan.created_at);
  document.getElementById("overview-subline").textContent = `Active target: ${scan.target_label} · Last scanned ${rel}`;
  document.getElementById("overview-last-time").textContent = new Date(scan.created_at).toLocaleString();

  // KPI cards (real data only)
  const counts = scan.severity_counts || {};
  const activeCount = (scan.findings || []).filter((f) => !f.fixed).length;
  const fixedCount = (scan.findings || []).filter((f) => f.fixed).length;
  const critHigh = (counts.Critical || 0) + (counts.High || 0);
  document.getElementById("ov-kpi-scans").textContent = String(sessionScans.length);
  document.getElementById("ov-kpi-scans-sub").textContent = sessionScans.length === 1 ? "1 scan in session" : `${sessionScans.length} scans in session`;
  document.getElementById("ov-kpi-critical").textContent = String(critHigh);
  document.getElementById("ov-kpi-critical-sub").textContent = `${counts.Critical || 0} Critical · ${counts.High || 0} High`;
  document.getElementById("ov-kpi-findings").textContent = String(activeCount);
  document.getElementById("ov-kpi-findings-sub").textContent = `${fixedCount} marked fixed`;
  document.getElementById("ov-kpi-score").textContent = `${scan.score}%`;
  document.getElementById("ov-kpi-score-sub").textContent = `Grade ${scan.grade} · ${scan.mode}`;

  // Gauge
  document.getElementById("ov-grade").textContent = scan.grade;
  document.getElementById("ov-score-sub").textContent = `${scan.score}/100`;
  const arc = document.getElementById("ov-gauge-arc");
  const circ = 289;
  arc.style.strokeDashoffset = String(circ - (circ * Math.max(0, Math.min(100, scan.score))) / 100);

  // Delta line ONLY when >=2 scans of the same target exist
  const sameTarget = sessionScans.filter((s) => s.target_label === scan.target_label);
  const deltaEl = document.getElementById("ov-delta-line");
  if (sameTarget.length >= 2) {
    const prev = sameTarget[1];
    const diff = scan.score - prev.score;
    deltaEl.textContent = `${diff >= 0 ? "+" : ""}${diff} points since last scan`;
    deltaEl.classList.remove("hidden");
  } else {
    deltaEl.classList.add("hidden");
  }

  document.getElementById("ov-summary-line").textContent =
    scan.ai_summary || scan.business_impact?.plain_summary || `${scan.findings.length} findings detected.`;
  const bdEl = document.getElementById("ov-grade-breakdown-line");
  if (bdEl) bdEl.textContent = scan.grade_breakdown || `${activeCount} active findings recorded.`;

  // Donut
  const labels = ["Critical", "High", "Medium", "Low"];
  const colors = ["#FF4D61", "#FF7A45", "#FFB547", "#38BDF8"];
  const vals = labels.map((l) => counts[l] || 0);
  document.getElementById("ov-donut-legend").innerHTML = labels
    .map((l, i) => `<div style="display:flex; justify-content:space-between; font-size:12.5px; margin-bottom:3px;"><span><span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${colors[i]};margin-right:6px;"></span>${l}</span><strong>${vals[i]}</strong></div>`)
    .join("");
  if (typeof Chart !== "undefined") {
    if (ovDonutChart) ovDonutChart.destroy();
    ovDonutChart = new Chart(document.getElementById("ov-donut"), {
      type: "doughnut",
      data: { labels, datasets: [{ data: vals, backgroundColor: colors, borderWidth: 0 }] },
      options: { plugins: { legend: { display: false } }, cutout: "68%" },
    });
    renderOverviewCharts(scan);
  }

  // Recent Activity
  const actEl = document.getElementById("ov-recent-activity");
  if (actEl) {
    actEl.innerHTML = sessionScans
      .slice(0, 4)
      .map(
        (s) => `<div class="activity-row" data-act-id="${escapeHtml(s.scan_id)}">
          <div style="min-width:0;">
            <div class="mono" style="font-size:12.5px; font-weight:600; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">${escapeHtml(s.target_label)}</div>
            <div class="muted" style="font-size:11.5px;">${escapeHtml(s.mode)} · ${formatRelativeTime(s.created_at)} · ${s.findings_count} findings</div>
          </div>
          <span class="sev ${s.grade === "A" || s.grade === "B" ? "sev-Safe" : s.grade === "C" ? "sev-Medium" : "sev-Critical"}">Grade ${escapeHtml(s.grade)} (${s.score}%)</span>
        </div>`
      )
      .join("");
    actEl.querySelectorAll(".activity-row").forEach((row) =>
      row.addEventListener("click", async () => {
        await loadScanIntoState(row.dataset.actId);
        switchPage("results");
      })
    );
  }

  // Six reviewer cards
  const agents = scan.agents || [];
  const completed = agents.filter((a) => a.status === "completed").length;
  document.getElementById("ov-agents-status").textContent = `${completed} of ${agents.length} completed`;
  document.getElementById("ov-reviewers-grid").innerHTML = agents
    .map((a) => {
      const pct = a.status === "completed" ? 100 : a.status === "skipped" ? 0 : 50;
      const color = a.findings_count > 0 ? "var(--sev-high)" : "var(--sev-safe)";
      const ic = REVIEWER_ICONS[a.name] || REVIEWER_ICONS.CodeInspector;
      const statusBadge =
        a.status === "completed"
          ? '<span style="color:var(--sev-safe); font-size:12px;" title="Completed">✓</span>'
          : a.status === "skipped"
          ? '<span class="muted" style="font-size:12px;" title="Skipped">—</span>'
          : '<span style="color:var(--sev-critical); font-size:12px;" title="Failed">!</span>';
      const subText =
        a.status === "skipped"
          ? scan.mode === "code"
            ? "Skipped (website only)"
            : "Skipped"
          : `${a.findings_count} findings`;
      return `<div class="reviewer-card">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
          <span style="width:30px; height:30px; border-radius:7px; display:inline-flex; align-items:center; justify-content:center; color:${ic.color}; background:${ic.bg}; border:1px solid ${ic.color}33;">${ic.svg}</span>
          ${statusBadge}
        </div>
        <div style="font-weight:600; font-size:13px;">${escapeHtml(a.display_name)}</div>
        <div class="muted" style="font-size:12px; margin-top:4px;">${escapeHtml(subText)}</div>
        <div class="progress-track"><div class="progress-fill" style="width:${pct}%; background:${color};"></div></div>
      </div>`;
    })
    .join("");

  renderOverviewFindingsList(scan);
}

function renderOverviewCharts(scan) {
  if (typeof Chart === "undefined") return;

  // 1. Security Score Trend Chart (real sessionScans history)
  const trendCanvas = document.getElementById("ov-trend-chart");
  const trendNote = document.getElementById("ov-trend-note");
  if (trendCanvas) {
    if (ovTrendChart) ovTrendChart.destroy();
    const history = [...sessionScans].slice(0, 12).reverse();
    if (trendNote) {
      trendNote.textContent = history.length <= 1 ? "Baseline scan (run more to track trend)" : `Last ${history.length} scans`;
    }
    const labels = history.map((s) => (s.target_label || "").slice(0, 16) || s.scan_id);
    const scores = history.map((s) => s.score);
    const ctx = trendCanvas.getContext("2d");
    const grad = ctx.createLinearGradient(0, 0, 0, 180);
    grad.addColorStop(0, "rgba(0, 217, 255, 0.28)");
    grad.addColorStop(1, "rgba(0, 217, 255, 0.0)");

    ovTrendChart = new Chart(trendCanvas, {
      type: "line",
      data: {
        labels,
        datasets: [
          {
            label: "Security Score",
            data: scores,
            borderColor: "#00D9FF",
            backgroundColor: grad,
            fill: true,
            tension: 0.32,
            pointRadius: 4,
            pointBackgroundColor: "#168BFF",
            pointBorderColor: "#00D9FF",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          y: { min: 0, max: 100, grid: { color: "rgba(148, 163, 184, 0.12)" }, ticks: { color: "#94A3B8" } },
          x: { grid: { display: false }, ticks: { color: "#94A3B8", maxRotation: 0 } },
        },
      },
    });
  }

  // 2. Findings by Category Horizontal Bar Chart (real active findings)
  const catCanvas = document.getElementById("ov-category-chart");
  const catNote = document.getElementById("ov-category-note");
  if (catCanvas) {
    if (ovCategoryChart) ovCategoryChart.destroy();
    const active = (scan.findings || []).filter((f) => !f.fixed);
    const map = {};
    active.forEach((f) => {
      const k = f.category || "General";
      map[k] = (map[k] || 0) + 1;
    });
    const sorted = Object.entries(map).sort((a, b) => b[1] - a[1]).slice(0, 6);
    if (catNote) catNote.textContent = active.length ? `${active.length} active findings` : "No active findings";

    ovCategoryChart = new Chart(catCanvas, {
      type: "bar",
      data: {
        labels: sorted.length ? sorted.map((x) => x[0]) : ["No issues"],
        datasets: [
          {
            label: "Findings",
            data: sorted.length ? sorted.map((x) => x[1]) : [0],
            backgroundColor: ["#FF4D61", "#FF7A45", "#FFB547", "#00D9FF", "#168BFF", "#19D38C"],
            borderRadius: 6,
            borderWidth: 0,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { beginAtZero: true, ticks: { precision: 0, color: "#94A3B8" }, grid: { color: "rgba(148, 163, 184, 0.12)" } },
          y: { ticks: { color: "#EAF2FF", font: { size: 11.5 } }, grid: { display: false } },
        },
      },
    });
  }
}

function renderOverviewFindingsList(scan) {
  const listEl = document.getElementById("ov-findings-list");
  const filtered = (scan.findings || []).filter((f) => ovSevFilter === "ALL" || f.severity === ovSevFilter).slice(0, 8);
  if (!filtered.length) {
    listEl.innerHTML = `<p class="muted" style="margin:0;">No findings in this severity filter.</p>`;
    return;
  }
  listEl.innerHTML = filtered
    .map(
      (f) => `<details class="finding-row">
        <summary>
          <span>${sevBadge(f.severity)} <strong>${escapeHtml(f.title)}</strong></span>
          <span class="muted mono" style="font-size:12px;">${escapeHtml(f.location)} · CVSS ${f.cvss}</span>
        </summary>
        <div class="finding-body">
          <p>${escapeHtml(f.description)}</p>
          <p><strong>Fix:</strong> ${escapeHtml(f.remediation)}</p>
          ${f.fix_diff ? `<pre class="code-block">${escapeHtml(f.fix_diff)}</pre>` : ""}
          <div style="display:flex; gap:8px; margin-top:8px;">
            <button type="button" class="btn btn-sm btn-primary ov-ask-btn" data-id="${escapeHtml(f.id)}">Ask about this</button>
            ${f.fix_diff ? `<button type="button" class="btn btn-sm ov-copy-btn" data-diff="${escapeHtml(f.fix_diff)}">Copy the fix</button>` : ""}
          </div>
        </div>
      </details>`
    )
    .join("");

  listEl.querySelectorAll(".ov-ask-btn").forEach((b) => {
    b.addEventListener("click", () => {
      const f = scan.findings.find((x) => x.id === b.dataset.id);
      if (f) openAnalystWithFinding(f);
    });
  });
  listEl.querySelectorAll(".ov-copy-btn").forEach((b) => {
    b.addEventListener("click", () => {
      navigator.clipboard?.writeText(b.dataset.diff || "");
      showToast("Copied the fix");
    });
  });
}

function renderReportPreviewCard(scanSummary) {
  const card = document.getElementById("rep-preview-card");
  if (!card) return;
  if (!scanSummary) {
    card.innerHTML = `<div class="muted" style="font-size:13px;">Select a report to inspect summary and quick exports.</div>`;
    return;
  }
  const s = scanSummary;
  card.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
      <span class="muted" style="font-size:12px; font-weight:600;">Selected Report</span>
      <span class="sev ${s.grade === "A" || s.grade === "B" ? "sev-Safe" : s.grade === "C" ? "sev-Medium" : "sev-Critical"}">Grade ${escapeHtml(s.grade)}</span>
    </div>
    <h3 class="mono" style="word-break:break-all; margin:0 0 6px;">${escapeHtml(s.target_label)}</h3>
    <div class="muted" style="font-size:12.5px; margin-bottom:14px;">Mode: <strong>${escapeHtml(s.mode)}</strong> · ${formatRelativeTime(s.created_at)}</div>
    <div class="card-elevated" style="display:flex; justify-content:space-between; margin-bottom:14px; font-size:13px;">
      <div><div class="muted" style="font-size:11.5px;">Score</div><strong>${s.score}/100</strong></div>
      <div><div class="muted" style="font-size:11.5px;">Findings</div><strong>${s.findings_count}</strong></div>
      <div><div class="muted" style="font-size:11.5px;">Tokens</div><strong>${(s.tokens_used || 0).toLocaleString()}</strong></div>
    </div>
    <div style="display:flex; flex-direction:column; gap:8px;">
      <button type="button" class="btn btn-primary btn-sm" id="rep-prev-open">Open Full Report</button>
      <button type="button" class="btn btn-sm" id="rep-prev-pdf">Download Expert PDF</button>
      <button type="button" class="btn btn-sm" id="rep-prev-simple-pdf">Download Simple PDF</button>
    </div>
  `;
  card.querySelector("#rep-prev-open")?.addEventListener("click", async () => {
    await loadScanIntoState(s.scan_id);
    switchPage("results");
  });
  card.querySelector("#rep-prev-pdf")?.addEventListener("click", () => {
    if (isServerlessMode || s._imported) {
      const scanObj = importedScans[s.scan_id] || getServerlessScans().find((x) => x.scan_id === s.scan_id);
      if (scanObj) downloadStatelessExport(scanObj, "pdf-expert");
      return;
    }
    window.open(`/api/scan/${s.scan_id}/export/pdf?variant=expert`, "_blank");
  });
  card.querySelector("#rep-prev-simple-pdf")?.addEventListener("click", () => {
    if (isServerlessMode || s._imported) {
      const scanObj = importedScans[s.scan_id] || getServerlessScans().find((x) => x.scan_id === s.scan_id);
      if (scanObj) downloadStatelessExport(scanObj, "pdf-simple");
      return;
    }
    window.open(`/api/scan/${s.scan_id}/export/pdf?variant=simple`, "_blank");
  });
}

function renderReportsTable() {
  const wrap = document.getElementById("reports-list-wrap");
  const kpiTotal = document.getElementById("rep-kpi-total");
  const kpiFindings = document.getElementById("rep-kpi-findings");
  const kpiLatest = document.getElementById("rep-kpi-latest");
  const kpiAvg = document.getElementById("rep-kpi-avg");

  if (kpiTotal) kpiTotal.textContent = String(sessionScans.length);
  if (kpiFindings) {
    const totalF = sessionScans.reduce((acc, s) => acc + (s.findings_count || 0), 0);
    kpiFindings.textContent = String(totalF);
  }
  if (kpiLatest) kpiLatest.textContent = sessionScans.length ? `Grade ${sessionScans[0].grade}` : "-";
  if (kpiAvg) {
    const avg = sessionScans.length
      ? Math.round(sessionScans.reduce((acc, s) => acc + (s.score || 0), 0) / sessionScans.length)
      : null;
    kpiAvg.textContent = avg !== null ? `${avg}/100` : "-";
  }

  if (!sessionScans.length) {
    wrap.innerHTML = `<p class="muted">No scans in this session yet.</p><button type="button" class="btn btn-primary btn-sm" id="rep-empty-start">Start a scan</button>`;
    wrap.querySelector("#rep-empty-start")?.addEventListener("click", () => switchPage("new-scan"));
    renderReportPreviewCard(null);
    return;
  }

  const q = (document.getElementById("rep-search")?.value || "").trim().toLowerCase();
  const modeFilter = document.getElementById("rep-mode-filter")?.value || "ALL";
  const gradeFilter = document.getElementById("rep-grade-filter")?.value || "ALL";

  const filtered = sessionScans.filter((s) => {
    if (modeFilter !== "ALL" && s.mode !== modeFilter) return false;
    if (gradeFilter !== "ALL" && s.grade !== gradeFilter) return false;
    if (q && !`${s.target_label} ${s.mode} ${s.grade}`.toLowerCase().includes(q)) return false;
    return true;
  });

  if (!filtered.length) {
    wrap.innerHTML = `<p class="muted" style="margin:0;">No reports match the current filters.</p>`;
    return;
  }

  wrap.innerHTML = `<div class="table-wrap"><table>
    <thead><tr><th>Target</th><th>Mode</th><th>Grade</th><th>Score</th><th>Findings</th><th>When</th><th>Actions</th></tr></thead>
    <tbody>
      ${filtered
        .map(
          (s) => `<tr class="rep-row" data-row-id="${escapeHtml(s.scan_id)}" style="cursor:pointer; ${selectedReportId === s.scan_id ? "background:rgba(0,217,255,0.06);" : ""}">
          <td class="mono" style="font-size:12.5px;">${escapeHtml(s.target_label)}</td>
          <td><span class="mode-pill">${escapeHtml(s.mode)}</span></td>
          <td><strong>${escapeHtml(s.grade)}</strong></td>
          <td>${s.score}/100</td>
          <td>${s.findings_count}</td>
          <td class="muted">${formatRelativeTime(s.created_at)}</td>
          <td style="display:flex; gap:6px; flex-wrap:wrap;">
            <button type="button" class="btn btn-sm btn-primary rep-open" data-id="${escapeHtml(s.scan_id)}">Open</button>
            <button type="button" class="btn btn-sm rep-rescan" data-id="${escapeHtml(s.scan_id)}">Re-scan</button>
            <button type="button" class="btn btn-sm rep-dl" data-id="${escapeHtml(s.scan_id)}">PDF</button>
            <button type="button" class="btn btn-sm btn-danger rep-del" data-id="${escapeHtml(s.scan_id)}">Delete</button>
          </td>
        </tr>`
        )
        .join("")}
    </tbody>
  </table></div>`;

  const activeSummary = filtered.find((s) => s.scan_id === selectedReportId) || filtered[0];
  selectedReportId = activeSummary.scan_id;
  renderReportPreviewCard(activeSummary);

  wrap.querySelectorAll(".rep-row").forEach((tr) =>
    tr.addEventListener("click", () => {
      selectedReportId = tr.dataset.rowId;
      renderReportsTable();
    })
  );

  wrap.querySelectorAll(".rep-open").forEach((b) =>
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      await loadScanIntoState(b.dataset.id);
      switchPage("results");
    })
  );
  wrap.querySelectorAll(".rep-rescan").forEach((b) =>
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      const importedObj = importedScans[b.dataset.id];
      if (isServerlessMode || importedObj) {
        const scanObj = importedObj || getServerlessScans().find((s) => s.scan_id === b.dataset.id);
        if (!scanObj) return;
        const r = await fetch("/api/scan/rescan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(scanObj),
        });
        if (r.ok) {
          const updated = await r.json();
          if (importedObj) {
            updated._imported = true;
            importedScans[updated.scan_id] = updated;
          } else {
            saveServerlessScan(updated);
          }
          await refreshScansList(b.dataset.id);
          showToast("Re-scan updated");
        }
        return;
      }
      const r = await fetch(`/api/scans/${b.dataset.id}/rescan`, { method: "POST" });
      if (r.ok) {
        await refreshScansList(b.dataset.id);
        showToast("Re-scan updated");
      }
    })
  );
  wrap.querySelectorAll(".rep-dl").forEach((b) =>
    b.addEventListener("click", (e) => {
      e.stopPropagation();
      const importedObj = importedScans[b.dataset.id];
      if (isServerlessMode || importedObj) {
        const scanObj = importedObj || getServerlessScans().find((s) => s.scan_id === b.dataset.id);
        if (scanObj) downloadStatelessExport(scanObj, "pdf-expert");
        return;
      }
      window.open(`/api/scan/${b.dataset.id}/export/pdf?variant=expert`, "_blank");
    })
  );
  wrap.querySelectorAll(".rep-del").forEach((b) =>
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (importedScans[b.dataset.id]) {
        delete importedScans[b.dataset.id];
        await refreshScansList();
        showToast("Imported scan removed");
        return;
      }
      if (isServerlessMode) {
        deleteServerlessScan(b.dataset.id);
        await refreshScansList();
        showToast("Scan deleted");
        return;
      }
      await fetch(`/api/scans/${b.dataset.id}`, { method: "DELETE" });
      await refreshScansList();
      showToast("Scan deleted");
    })
  );

  renderTrendChartAndDiffSelectors();
}

function renderTrendChartAndDiffSelectors() {
  const baseSel = document.getElementById("diff-base-select");
  const currSel = document.getElementById("diff-curr-select");
  if (baseSel && currSel) {
    const opts = sessionScans
      .map((s) => `<option value="${escapeHtml(s.scan_id)}">${escapeHtml(s.target_label)} (${s.grade}, ${s.score})</option>`)
      .join("");
    baseSel.innerHTML = opts;
    currSel.innerHTML = opts;
    if (sessionScans.length >= 2) {
      currSel.value = sessionScans[0].scan_id;
      baseSel.value = sessionScans[1].scan_id;
    }
  }
  const canvas = document.getElementById("rep-trend-chart");
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext("2d");
  const w = canvas.clientWidth || 360;
  const h = canvas.clientHeight || 160;
  canvas.width = w;
  canvas.height = h;
  ctx.clearRect(0, 0, w, h);
  const pts = [...sessionScans].slice(0, 12).reverse();
  if (!pts.length) {
    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px Inter, sans-serif";
    ctx.fillText("Run scans to view score trend over time.", 14, h / 2);
    return;
  }
  const padL = 32;
  const padR = 14;
  const padT = 14;
  const padB = 22;
  const plotW = Math.max(40, w - padL - padR);
  const plotH = Math.max(40, h - padT - padB);
  ctx.strokeStyle = "rgba(148,163,184,0.18)";
  ctx.lineWidth = 1;
  [0, 50, 100].forEach((val) => {
    const y = padT + plotH * (1 - val / 100);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.fillStyle = "#94a3b8";
    ctx.font = "10px JetBrains Mono, monospace";
    ctx.fillText(String(val), 4, y + 3);
  });
  ctx.strokeStyle = "#00D9FF";
  ctx.lineWidth = 2.2;
  ctx.beginPath();
  pts.forEach((s, idx) => {
    const x = pts.length === 1 ? padL + plotW / 2 : padL + (idx / (pts.length - 1)) * plotW;
    const y = padT + plotH * (1 - Math.max(0, Math.min(100, s.score || 0)) / 100);
    if (idx === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();
  pts.forEach((s, idx) => {
    const x = pts.length === 1 ? padL + plotW / 2 : padL + (idx / (pts.length - 1)) * plotW;
    const y = padT + plotH * (1 - Math.max(0, Math.min(100, s.score || 0)) / 100);
    ctx.fillStyle = s.score >= 80 ? "#19D38C" : s.score >= 55 ? "#FFB547" : "#FF4D61";
    ctx.beginPath();
    ctx.arc(x, y, 4, 0, Math.PI * 2);
    ctx.fill();
  });
}

function renderResultsPage(scan) {
  document.getElementById("res-grade").textContent = scan.grade;
  document.getElementById("res-score-sub").textContent = `${scan.score} / 100`;
  const arc = document.getElementById("res-gauge-arc");
  if (arc) {
    const circ = 289;
    arc.style.strokeDashoffset = String(circ - (circ * Math.max(0, Math.min(100, scan.score))) / 100);
  }
  document.getElementById("res-target-meta").textContent = `${scan.target_label} · Scan ${scan.scan_id} · ${formatRelativeTime(scan.created_at)}`;
  document.getElementById("res-exec-headline").textContent = scan.simple_report?.headline_en || "Security posture summary";
  document.getElementById("res-exec-body").textContent = scan.ai_summary || scan.simple_report?.what_this_means_en || "";
  document.getElementById("res-grade-breakdown").textContent = scan.grade_breakdown || "";
  document.getElementById("res-verify-panel")?.classList.add("hidden");
  const focusUl = document.getElementById("res-role-focus");
  if (focusUl) focusUl.classList.add("hidden");
  document.querySelectorAll("[data-role-view]").forEach((btn) => {
    btn.classList.toggle("btn-primary", btn.dataset.roleView === "executive");
  });

  const fixNowCnt = (scan.roadmap || []).filter((r) => r.bucket === "Fix Now").length;
  const weekCnt = (scan.roadmap || []).filter((r) => r.bucket === "This Week").length;
  document.getElementById("res-pill-fixnow").textContent = `${fixNowCnt} Fix now`;
  document.getElementById("res-pill-week").textContent = `${weekCnt} Fix this week`;

  const sameTarget = sessionScans.filter((s) => s.target_label === scan.target_label);
  const deltaPill = document.getElementById("res-pill-delta");
  if (sameTarget.length >= 2) {
    const diff = scan.score - sameTarget[1].score;
    deltaPill.textContent = `${diff >= 0 ? "+" : ""}${diff} points since last scan`;
    deltaPill.classList.remove("hidden");
  } else {
    deltaPill.classList.add("hidden");
  }

  document.getElementById("res-verdict").textContent = scan.grade === "A" || scan.grade === "B" ? "Strong" : scan.grade === "C" ? "Needs attention" : "Action needed";
  const fbText = scan.fallback_note ? ` · ${scan.fallback_note}` : "";
  document.getElementById("res-token-usage").textContent = `AI usage this scan: ${(scan.tokens_used || 0).toLocaleString()} tokens${fbText}`;

  const resCon = document.getElementById("res-console-body");
  if (resCon) {
    resCon.textContent = "";
    (scan.console_logs || []).forEach((entry) => appendConsoleLineTo(resCon, entry, false));
  }

  const errBox = document.getElementById("res-ai-error");
  if (scan.ai_error) {
    errBox.classList.remove("hidden");
    document.getElementById("res-ai-error-text").textContent = scan.ai_error;
  } else {
    errBox.classList.add("hidden");
  }

  renderSeverityDonut(scan.severity_counts || {});
  renderSimpleTab(
    scan,
    localStorage.getItem("cph_lang") || "en",
    (fid) => {
      document.querySelector('[data-report-mode="expert"]')?.click();
      document.querySelector('[data-res-tab="expert"]')?.click();
      const f = scan.findings.find((x) => x.id === fid);
      if (f) openAnalystWithFinding(f);
    },
    () => {
      document.getElementById("analyst-panel").classList.remove("hidden");
      sendChat({
        message: "What is the fastest path to improve this grade?",
        logEl: document.getElementById("panel-messages"),
        stopBtn: document.getElementById("panel-stop-btn"),
        lang: document.getElementById("panel-lang").value,
      });
    }
  );
  renderExpertTab(
    scan,
    async (fid) => {
      if (isStatelessScan(scan)) {
        const r = await fetch(`/api/scan/findings/${fid}/toggle-fix`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(scan),
        });
        if (r.ok) {
          const updated = await r.json();
          if (scan._imported) {
            updated._imported = true;
            importedScans[updated.scan_id] = updated;
          } else {
            saveServerlessScan(updated);
          }
          await refreshScansList(updated.scan_id);
          showToast("Updated finding status");
        }
        return;
      }
      const r = await fetch(`/api/scan/${scan.scan_id}/findings/${fid}/toggle-fix`, { method: "POST" });
      if (r.ok) {
        await refreshScansList(scan.scan_id);
        showToast("Updated finding status");
      }
    },
    (f) => openAnalystWithFinding(f)
  );
  renderCookiesTab(scan);
  renderHeadersTab(scan);
  renderChainsTab(scan);
  renderReplayTab(scan);
  renderThreatModelTab(scan);
  renderComplianceTab(scan);
  renderRoadmapTab(scan);
  renderSbomTab(scan);
}

async function refreshNotifications() {
  const resp = await fetch("/api/notifications");
  if (!resp.ok) return;
  const data = await resp.json();
  const badge = document.getElementById("notif-unread-badge");
  if (data.unread_count > 0) {
    badge.textContent = String(data.unread_count);
    badge.classList.remove("hidden");
  } else {
    badge.classList.add("hidden");
  }
  const list = document.getElementById("notif-list");
  if (!data.items?.length) {
    list.textContent = "Nothing new.";
    return;
  }
  list.innerHTML = data.items
    .map(
      (n) => `<div style="padding:7px 0; border-bottom:1px solid var(--border); ${n.read ? "opacity:0.65;" : ""}">
        <div>${escapeHtml(n.message)}</div>
        <div class="muted" style="font-size:11px;">${formatRelativeTime(n.created_at)}</div>
      </div>`
    )
    .join("");
}

function openScanModal(triggerEl = null) {
  lastFocusedBeforeModal = triggerEl || document.activeElement;
  document.getElementById("scan-modal").classList.remove("hidden");
  validateModalForm();
  document.getElementById("modal-website-url")?.focus();
}

function closeScanModal() {
  document.getElementById("scan-modal").classList.add("hidden");
  if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
    lastFocusedBeforeModal.focus();
  }
}

function validateModalForm() {
  const consent = document.getElementById("modal-consent").checked;
  const btn = document.getElementById("modal-start-btn");
  const reason = document.getElementById("modal-inline-reason");
  let hasInput = false;
  if (modalTab === "website") hasInput = Boolean(document.getElementById("modal-website-url").value.trim());
  if (modalTab === "github") hasInput = Boolean(document.getElementById("modal-github-url").value.trim());
  if (modalTab === "upload") hasInput = Boolean(getSelectedFile("modal-file-input"));
  if (modalTab === "paste") hasInput = Boolean(document.getElementById("modal-paste-code").value.trim());
  if (modalTab === "full") {
    const u = Boolean(document.getElementById("modal-full-url")?.value.trim());
    const c = Boolean(getSelectedFile("modal-full-file-input") || document.getElementById("modal-full-github-url")?.value.trim());
    hasInput = u && c;
  }

  btn.disabled = !(hasInput && consent);
  if (!hasInput) {
    reason.textContent =
      modalTab === "full"
        ? "Enter BOTH a website URL and a project archive or GitHub repo."
        : "Enter a target URL, repository, file, or code snippet.";
  } else if (!consent) reason.textContent = "Confirm permission using the checkbox above.";
  else reason.textContent = "Ready to start passive/static scan.";
}

function validateNewScanForm() {
  const consent = document.getElementById("ns-consent")?.checked;
  const btn = document.getElementById("ns-start-btn");
  const reason = document.getElementById("ns-inline-reason");
  const sumTarget = document.getElementById("ns-sum-target");
  const sumType = document.getElementById("ns-sum-type");
  const sumRev = document.getElementById("ns-sum-reviewers");
  if (!btn || !reason) return;

  let targetText = "Not set";
  let hasInput = false;
  if (newScanTab === "website") {
    const val = document.getElementById("ns-website-url").value.trim();
    hasInput = Boolean(val);
    targetText = val || "Not set";
    if (sumType) sumType.textContent = document.getElementById("ns-verified-chk")?.checked ? "Website Scan (Verified Owner)" : "Website Scan (Passive)";
    if (sumRev) sumRev.textContent = "Web & Transport Specialists";
  } else if (newScanTab === "upload") {
    const f = getSelectedFile("ns-file-input");
    hasInput = Boolean(f);
    targetText = f ? f.name : "Not set";
    if (sumType) sumType.textContent = "Static Project & Supply Chain";
    if (sumRev) sumRev.textContent = "Code, Secrets, Infra & Auth";
  } else if (newScanTab === "github") {
    const val = document.getElementById("ns-github-url").value.trim();
    hasInput = Boolean(val);
    targetText = val || "Not set";
    if (sumType) sumType.textContent = "GitHub Repository Audit";
    if (sumRev) sumRev.textContent = "Code, Secrets, Infra & Auth";
  } else if (newScanTab === "full") {
    const u = document.getElementById("ns-full-url")?.value.trim() || "";
    const f = getSelectedFile("ns-full-file-input");
    const gh = document.getElementById("ns-full-github-url")?.value.trim() || "";
    hasInput = Boolean(u && (f || gh));
    targetText = u && (f || gh) ? `${u} + ${f ? f.name : gh}` : u || (f ? f.name : gh) || "Not set";
    if (sumType) sumType.textContent = "Full (Code + Live Website)";
    if (sumRev) sumRev.textContent = "All 6 Specialists Active";
  } else {
    const val = document.getElementById("ns-paste-code").value.trim();
    const fn = document.getElementById("ns-paste-filename").value.trim() || "app.py";
    hasInput = Boolean(val);
    targetText = hasInput ? fn : "Not set";
    if (sumType) sumType.textContent = "Static Code Snippet";
    if (sumRev) sumRev.textContent = "Code & Secrets Specialists";
  }

  if (sumTarget) sumTarget.textContent = targetText;
  btn.disabled = !(hasInput && consent);
  if (!hasInput) {
    reason.textContent =
      newScanTab === "full"
        ? "Provide BOTH a target website URL and a project archive or GitHub URL."
        : "Enter a target URL, repository, archive, or code snippet.";
  } else if (!consent) reason.textContent = "Confirm permission using the checkbox above.";
  else reason.textContent = "Ready to start passive/static scan.";
}

function validateEmptyForm() {
  const consent = document.getElementById("empty-consent")?.checked;
  const hasUrl = Boolean(document.getElementById("empty-url-input")?.value.trim());
  const hasFile = Boolean(getSelectedFile("empty-file-input"));
  const btn = document.getElementById("empty-start-btn");
  if (btn) btn.disabled = !((hasUrl || hasFile) && consent);
}

function validateOvQuickForm() {
  const consent = document.getElementById("ov-consent")?.checked;
  const hasInput =
    ovScanTab === "url"
      ? Boolean(document.getElementById("ov-url-input")?.value.trim())
      : Boolean(getSelectedFile("ov-file-input"));
  const btn = document.getElementById("ov-start-btn");
  if (btn) btn.disabled = !(hasInput && consent);
}

function appendConsoleLineTo(container, entry, autoScroll = true) {
  if (!container) return;
  while (container.childElementCount >= 1000) {
    container.removeChild(container.firstChild);
  }
  const line = document.createElement("div");
  line.className = `console-line console-${entry.level || "progress"}`;

  const tsSpan = document.createElement("span");
  tsSpan.className = "console-ts";
  tsSpan.textContent = `[${entry.ts || "00:00.0"}]`;

  const revSpan = document.createElement("span");
  revSpan.className = "console-rev";
  revSpan.textContent = `${entry.reviewer || "system"}`;

  const msgSpan = document.createElement("span");
  msgSpan.textContent = entry.message || "";

  line.appendChild(tsSpan);
  line.appendChild(revSpan);
  line.appendChild(msgSpan);
  container.appendChild(line);

  if (autoScroll) {
    container.scrollTop = container.scrollHeight;
  }
}

function pushConsoleEvent(entry) {
  const plain = `[${entry.ts || "00:00.0"}] ${entry.reviewer || "system"}  ${entry.message || ""}`;
  consolePlainLines.push(plain);
  if (consolePlainLines.length > 1000) consolePlainLines.shift();

  const ovBody = document.getElementById("ov-console-body");
  appendConsoleLineTo(ovBody, entry, true);

  if (consolePaused) {
    consoleBuffer.push(entry);
    return;
  }
  const liveBody = document.getElementById("live-console-body");
  const autoScroll = document.getElementById("console-autoscroll")?.checked ?? true;
  appendConsoleLineTo(liveBody, entry, autoScroll);
}

function setLiveStage(stageIdx) {
  for (let i = 1; i <= 4; i++) {
    const el = document.getElementById(`live-stage-${i}`);
    if (!el) continue;
    el.classList.remove("active", "done");
    if (i < stageIdx) el.classList.add("done");
    else if (i === stageIdx) el.classList.add("active");
  }
}

function setLiveProgress(pct, stageText, stageIdx = null) {
  const pctEl = document.getElementById("live-progress-pct");
  const arcEl = document.getElementById("live-progress-arc");
  const stageEl = document.getElementById("live-current-stage");
  const clamped = Math.max(0, Math.min(100, pct));
  if (pctEl) pctEl.textContent = `${clamped}%`;
  if (arcEl) {
    const circ = 289;
    arcEl.style.strokeDashoffset = String(circ - (circ * clamped) / 100);
  }
  if (stageEl && stageText) stageEl.textContent = stageText;
  if (stageIdx !== null) setLiveStage(stageIdx);
}

function updateLiveProgressFromAgents(stageHint = null) {
  const total = REVIEWER_DEFS.length;
  const doneCount = REVIEWER_DEFS.filter((r) => ["completed", "skipped", "failed"].includes(liveAgentStates[r.name])).length;
  const running = REVIEWER_DEFS.find((r) => liveAgentStates[r.name] === "running");
  const pct = Math.min(86, Math.round((doneCount / total) * 86) + (running ? 6 : 0));
  const label = stageHint || (running ? `${running.display}...` : doneCount === total ? "Synthesizing findings..." : "Initializing reviewers...");
  const stageIdx = liveAgentStates.ReconMapper === "running" || doneCount === 0 ? 2 : doneCount < total ? 3 : 4;
  setLiveProgress(pct, label, stageIdx);
}

function stopLiveTimer() {
  liveScanActive = false;
  if (liveElapsedTimer) {
    clearInterval(liveElapsedTimer);
    liveElapsedTimer = null;
  }
  document.getElementById("nav-live-badge")?.classList.add("hidden");
  syncLiveIdleBanner();
}

function connectScanStream(scanId, targetLabel) {
  if (activeEventSource) activeEventSource.close();
  const qs = lastSseEventId > 0 ? `?last_event_id=${lastSseEventId}` : "";
  activeEventSource = new EventSource(`/api/scan/${scanId}/stream${qs}`);
  const feedState = { first: true };

  activeEventSource.addEventListener("console_line", (e) => {
    if (e.lastEventId) lastSseEventId = Math.max(lastSseEventId, Number(e.lastEventId));
    const payload = JSON.parse(e.data);
    pushConsoleEvent(payload.data);
  });

  activeEventSource.addEventListener("agent_update", (e) => {
    if (e.lastEventId) lastSseEventId = Math.max(lastSseEventId, Number(e.lastEventId));
    const d = JSON.parse(e.data).data;
    _handleAgentUpdateEvent(d, feedState);
  });

  activeEventSource.addEventListener("synthesis_started", (e) => {
    if (e.lastEventId) lastSseEventId = Math.max(lastSseEventId, Number(e.lastEventId));
    setLiveProgress(92, "Lead analyst synthesizing report...", 4);
  });

  activeEventSource.addEventListener("scan_complete", async (e) => {
    if (e.lastEventId) lastSseEventId = Math.max(lastSseEventId, Number(e.lastEventId));
    activeEventSource.close();
    stopLiveTimer();
    setLiveProgress(100, "Assessment complete", 5);
    const statusPill = document.getElementById("live-status-pill");
    if (statusPill) statusPill.textContent = "Completed";
    document.getElementById("ov-console-bar").classList.add("hidden");
    await refreshScansList(scanId);
    await refreshNotifications();
    await refreshStatus();
    switchPage("results");
  });

  activeEventSource.onerror = () => {
    if (!activeEventSource || activeEventSource.readyState === EventSource.CLOSED) return;
    pushConsoleEvent({ ts: "--:--.-", reviewer: "stream", level: "warn", message: "Connection lost, reconnecting..." });
    activeEventSource.close();
    setTimeout(() => connectScanStream(scanId, targetLabel), 1500);
  };
}

function _initLiveScanView(targetLabel) {
  closeScanModal();
  consolePaused = false;
  consoleBuffer = [];
  consolePlainLines = [];
  lastSseEventId = 0;
  liveScanActive = true;
  liveAgentStates = {};
  REVIEWER_DEFS.forEach((r) => (liveAgentStates[r.name] = "pending"));
  liveStartedAtMs = Date.now();
  if (liveElapsedTimer) clearInterval(liveElapsedTimer);
  const elapsedEl = document.getElementById("live-elapsed");
  if (elapsedEl) elapsedEl.textContent = "00:00";
  liveElapsedTimer = setInterval(() => {
    if (!elapsedEl) return;
    const sec = Math.floor((Date.now() - liveStartedAtMs) / 1000);
    const m = String(Math.floor(sec / 60)).padStart(2, "0");
    const s = String(sec % 60).padStart(2, "0");
    elapsedEl.textContent = `${m}:${s}`;
  }, 1000);

  const statusPill = document.getElementById("live-status-pill");
  if (statusPill) statusPill.textContent = "Scanning";
  setLiveProgress(6, "Preparing target & safety gates...", 1);
  document.getElementById("live-console-body").textContent = "";
  document.getElementById("ov-console-body").textContent = "";
  document.getElementById("ov-console-bar").classList.remove("hidden");
  document.getElementById("ov-console-bar-label").textContent = `Scan console: scanning ${targetLabel}`;
  document.getElementById("nav-live-badge")?.classList.remove("hidden");
  document.getElementById("live-target-label").textContent = targetLabel;
  document.getElementById("live-findings-feed").innerHTML = "Waiting for reviewers...";
  document.getElementById("live-reviewers-list").innerHTML = REVIEWER_DEFS.map((r) => {
    const ic = REVIEWER_ICONS[r.name] || REVIEWER_ICONS.CodeInspector;
    return `<div style="display:flex; justify-content:space-between; align-items:center; gap:10px; padding:10px 0; border-bottom:1px solid var(--border);" id="live-row-${r.name}">
      <div style="display:flex; align-items:center; gap:10px; min-width:0;">
        <span style="width:28px; height:28px; border-radius:7px; display:inline-flex; align-items:center; justify-content:center; flex-shrink:0; color:${ic.color}; background:${ic.bg}; border:1px solid ${ic.color}33;">${ic.svg}</span>
        <div style="min-width:0;">
          <strong>${escapeHtml(r.display)}</strong>
          <div class="muted" id="live-msg-${r.name}" style="font-size:12.5px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">Waiting...</div>
        </div>
      </div>
      <span class="sev sev-Info" id="live-cnt-${r.name}" style="font-size:11.5px;">Pending</span>
    </div>`;
  }).join("");
  syncLiveIdleBanner();
  switchPage("live");
}

function _handleAgentUpdateEvent(d, feedState) {
  const feed = document.getElementById("live-findings-feed");
  const msgEl = document.getElementById(`live-msg-${d.agent}`);
  const cntEl = document.getElementById(`live-cnt-${d.agent}`);
  liveAgentStates[d.agent] = d.status;
  if (msgEl) msgEl.textContent = d.message || "";
  if (cntEl) {
    cntEl.textContent = d.status === "completed" ? `${d.findings_count} found` : d.status;
    cntEl.className = `sev ${d.status === "completed" ? "sev-Safe" : d.status === "failed" ? "sev-Critical" : d.status === "running" ? "sev-Low" : "sev-Info"}`;
  }
  updateLiveProgressFromAgents();
  if (d.sample_titles?.length) {
    if (feedState.first) {
      feed.innerHTML = "";
      feedState.first = false;
    }
    d.sample_titles.forEach((t) => {
      const div = document.createElement("div");
      div.style.cssText = "padding:7px 2px; border-bottom:1px solid var(--border); font-size:13px;";
      div.textContent = `${d.display_name}: ${t}`;
      feed.appendChild(div);
    });
  }
}

async function launchScan(formData, label) {
  const uploadedFile = formData.get("file");
  if (uploadedFile && typeof uploadedFile === "object" && uploadedFile.size > maxUploadMb * 1024 * 1024) {
    showToast(`File exceeds the ${maxUploadMb} MB upload limit.`);
    return;
  }

  if (isServerlessMode) {
    const resp = await fetch("/api/scan/stream", { method: "POST", body: formData });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ detail: "Scan failed to start" }));
      showToast(err.detail);
      return;
    }
    _initLiveScanView(label);
    const feedState = { first: true };
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let evName = "message";
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() || "";
        for (const line of lines) {
          if (line.startsWith("event: ")) evName = line.slice(7).trim();
          else if (line.startsWith("data: ")) {
            const payload = JSON.parse(line.slice(6));
            if (evName === "console_line") {
              pushConsoleEvent(payload.data);
            } else if (evName === "agent_update") {
              _handleAgentUpdateEvent(payload.data, feedState);
            } else if (evName === "synthesis_started") {
              setLiveProgress(92, "Lead analyst synthesizing report...", 4);
            } else if (evName === "result") {
              const scanResult = payload.data;
              saveServerlessScan(scanResult);
              stopLiveTimer();
              setLiveProgress(100, "Assessment complete", 5);
              document.getElementById("ov-console-bar").classList.add("hidden");
              await refreshScansList(scanResult.scan_id);
              await refreshStatus();
              switchPage("results");
            } else if (evName === "scan_error") {
              stopLiveTimer();
              showToast(payload.data?.error || "Scan failed");
            }
          }
        }
      }
    } catch (err) {
      stopLiveTimer();
      showToast(`Scan stream interrupted: ${err.message}`);
    }
    return;
  }

  const resp = await fetch("/api/scan/start", { method: "POST", body: formData });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({ detail: "Scan failed to start" }));
    showToast(err.detail);
    return;
  }
  const data = await resp.json();
  _initLiveScanView(data.target_label || label);
  connectScanStream(data.scan_id, data.target_label || label);
}

function runSample(sampleName) {
  const fd = new FormData();
  fd.append("consent", "true");
  fd.append("sample_target", sampleName);
  const mode = sampleName === "vulnerable_site" ? "website" : sampleName === "full_sample" ? "full" : "code";
  fd.append("mode", mode);
  launchScan(fd, sampleName);
}

function openAnalystWithFinding(finding) {
  attachedFinding = { id: finding.id, title: finding.title, location: finding.location };
  document.getElementById("analyst-panel").classList.remove("hidden");
  updateAnalystChips();
  sendChat({
    message: `How should I fix ${finding.title}?`,
    logEl: document.getElementById("panel-messages"),
    stopBtn: document.getElementById("panel-stop-btn"),
    lang: document.getElementById("panel-lang").value,
  });
}

function updateAnalystChips() {
  const ctxChip = document.getElementById("panel-context-chip");
  if (attachedFinding) {
    ctxChip.classList.remove("hidden");
    document.getElementById("panel-context-text").textContent = `Talking about: ${attachedFinding.title} (${attachedFinding.location})`;
  } else {
    ctxChip.classList.add("hidden");
  }
  const scopeText = currentScan ? `Scoped to: ${currentScan.target_label}` : "General security";
  document.getElementById("panel-scope-label").textContent = scopeText;
  document.getElementById("full-analyst-scope").textContent = scopeText;

  const chips = currentScan
    ? ["What should I fix first?", "Explain this to my manager", "Is my cookie setup safe?"]
    : ["Which scan mode should I choose?", "What makes a cookie unsafe?"];

  for (const [cid, logId, stopId, langId] of [
    ["panel-chips", "panel-messages", "panel-stop-btn", "panel-lang"],
    ["full-analyst-chips", "full-analyst-messages", "full-analyst-stop", "full-analyst-lang"],
  ]) {
    const el = document.getElementById(cid);
    if (!el) continue;
    el.innerHTML = chips.map((c) => `<button type="button" class="chip-btn" data-q="${escapeHtml(c)}">${escapeHtml(c)}</button>`).join("");
    el.querySelectorAll(".chip-btn").forEach((b) =>
      b.addEventListener("click", () =>
        sendChat({
          message: b.dataset.q,
          logEl: document.getElementById(logId),
          stopBtn: document.getElementById(stopId),
          lang: document.getElementById(langId).value,
        })
      )
    );
  }
}

async function sendChat({ message, logEl, stopBtn, lang = "en", explainSimple = false, scanIdOverride = undefined }) {
  const scanId = scanIdOverride !== undefined ? scanIdOverride : currentScan?.scan_id || null;
  const key = scanId || "general";
  chatHistories[key] = chatHistories[key] || [];

  const u = document.createElement("div");
  u.className = "msg msg-user";
  u.textContent = message;
  logEl.appendChild(u);

  const a = document.createElement("div");
  a.className = "msg msg-assistant";
  a.innerHTML = `<span class="typing-dots" aria-label="Thinking"><span></span><span></span><span></span></span>`;
  logEl.appendChild(a);
  logEl.scrollTop = logEl.scrollHeight;

  if (activeStreamAbort) activeStreamAbort.abort();
  activeStreamAbort = new AbortController();
  if (stopBtn) stopBtn.classList.remove("hidden");

  let full = "";
  try {
    const resp = await fetch("/api/guide/chat/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: activeStreamAbort.signal,
      body: JSON.stringify({
        scan_id: scanId,
        scan_result: isStatelessScan(currentScan) && scanId ? currentScan : null,
        message,
        finding_id: attachedFinding?.id || null,
        language: lang,
        explain_simple: explainSimple,
        history: chatHistories[key].slice(-8),
      }),
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ detail: "Request failed" }));
      a.textContent = err.detail;
      return;
    }
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let evName = "message";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const line of lines) {
        if (line.startsWith("event: ")) evName = line.slice(7).trim();
        else if (line.startsWith("data: ")) {
          const payload = JSON.parse(line.slice(6));
          if (evName === "token") {
            full += payload.text;
            a.innerHTML = renderMarkdownSafe(full);
            wireCodeCopyButtons(a);
            logEl.scrollTop = logEl.scrollHeight;
          } else if (evName === "error") {
            a.innerHTML = `<span style="color:var(--sev-critical);">${escapeHtml(payload.error)}</span>`;
          }
        }
      }
    }
    if (full) {
      chatHistories[key].push({ role: "user", content: message });
      chatHistories[key].push({ role: "assistant", content: full });
    }
    refreshStatus();
  } catch (err) {
    a.textContent = err.name === "AbortError" ? full || "(Stopped)" : `The AI explanation failed: ${err.message}. Retry`;
  } finally {
    if (stopBtn) stopBtn.classList.add("hidden");
    activeStreamAbort = null;
  }
}

function renderTopbarSearch(query) {
  const box = document.getElementById("topbar-search-results");
  if (!box) return;
  const q = (query || "").trim().toLowerCase();
  if (!q) {
    box.classList.add("hidden");
    box.innerHTML = "";
    return;
  }

  const hits = [];
  const pages = [
    { label: "Overview — Security Command Center", page: "overview" },
    { label: "New Scan — Launch Assessment", page: "new-scan" },
    { label: "Live Scan — Real-time Telemetry", page: "live" },
    { label: "Reports — Scan History & Exports", page: "reports" },
    { label: "Ask the Analyst — AI Chat", page: "analyst" },
    { label: "Security & Ethics — Architecture", page: "security" },
    { label: "Settings — Preferences & AI Status", page: "settings" },
  ];
  pages.forEach((p) => {
    if (p.label.toLowerCase().includes(q)) hits.push({ kind: "Page", title: p.label, action: () => switchPage(p.page) });
  });
  sessionScans.forEach((s) => {
    if (`${s.target_label} ${s.grade} ${s.mode}`.toLowerCase().includes(q)) {
      hits.push({
        kind: `Scan (${s.grade})`,
        title: s.target_label,
        action: async () => {
          await loadScanIntoState(s.scan_id);
          switchPage("results");
        },
      });
    }
  });
  if (currentScan?.findings?.length) {
    currentScan.findings
      .filter((f) => `${f.title} ${f.location} ${f.cwe}`.toLowerCase().includes(q))
      .slice(0, 5)
      .forEach((f) => {
        hits.push({
          kind: f.severity,
          title: `${f.title} (${f.location})`,
          action: () => {
            switchPage("results");
            document.querySelector('[data-report-mode="expert"]')?.click();
            document.querySelector('[data-res-tab="expert"]')?.click();
            openAnalystWithFinding(f);
          },
        });
      });
  }

  if (!hits.length) {
    box.innerHTML = `<div class="muted" style="padding:8px 10px; font-size:12.5px;">No matches for "${escapeHtml(query)}".</div>`;
    box.classList.remove("hidden");
    return;
  }

  box.innerHTML = hits
    .slice(0, 8)
    .map(
      (h, idx) =>
        `<button type="button" class="search-hit-item" data-hit-idx="${idx}">
          <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(h.title)}</span>
          <span class="nav-badge">${escapeHtml(h.kind)}</span>
        </button>`
    )
    .join("");
  box.classList.remove("hidden");
  box.querySelectorAll(".search-hit-item").forEach((btn) =>
    btn.addEventListener("click", () => {
      box.classList.add("hidden");
      hits[Number(btn.dataset.hitIdx)]?.action();
    })
  );
}

let introDismissed = false;
let introRafId = null;
let introAutoTimer = null;

function dismissWelcomeIntro() {
  const overlay = document.getElementById("cph-intro");
  if (!overlay || introDismissed) return;
  introDismissed = true;
  if (introAutoTimer) clearTimeout(introAutoTimer);
  if (introRafId) cancelAnimationFrame(introRafId);
  introAutoTimer = null;
  introRafId = null;
  overlay.classList.add("is-leaving");
  setTimeout(() => overlay.classList.add("hidden"), 560);
}

function startWelcomeIntro(forceReplay = false) {
  const overlay = document.getElementById("cph-intro");
  if (!overlay) return;
  const enabled = localStorage.getItem("cph_intro_enabled") !== "false";
  const reducedMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches;

  if (!forceReplay && (!enabled || reducedMotion)) {
    overlay.classList.add("hidden");
    introDismissed = true;
    return;
  }

  introDismissed = false;
  if (introAutoTimer) clearTimeout(introAutoTimer);
  if (introRafId) cancelAnimationFrame(introRafId);
  overlay.classList.remove("hidden", "is-leaving");

  const bar = document.getElementById("intro-progress-fill");
  const titleEl = document.getElementById("intro-title-text");
  const subEl = document.getElementById("intro-sub");
  const targetTitle = "Cyber PowerHouse";

  if (bar) {
    bar.classList.remove("is-running");
    void bar.offsetWidth;
    bar.classList.add("is-running");
  }
  if (subEl) subEl.textContent = "Initializing Security Command Center · 6 Specialist Reviewers";

  // Binary rain (0s & 1s) on canvas
  const canvas = document.getElementById("intro-binary-canvas");
  if (canvas) {
    const ctx = canvas.getContext("2d");
    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    };
    resize();
    const fontSize = 15;
    const cols = Math.max(10, Math.floor(canvas.width / fontSize));
    const drops = Array.from({ length: cols }, () => Math.floor(Math.random() * -24));
    let lastDraw = 0;

    const tick = (now) => {
      if (introDismissed) return;
      if (now - lastDraw >= 48) {
        lastDraw = now;
        ctx.fillStyle = "rgba(5, 9, 17, 0.22)";
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.font = `600 ${fontSize}px "JetBrains Mono", monospace`;
        for (let i = 0; i < drops.length; i++) {
          const ch = Math.random() > 0.5 ? "1" : "0";
          ctx.fillStyle = i % 3 === 0 ? "rgba(22, 139, 255, 0.8)" : "rgba(0, 217, 255, 0.82)";
          ctx.fillText(ch, i * fontSize, drops[i] * fontSize);
          if (drops[i] * fontSize > canvas.height && Math.random() > 0.96) {
            drops[i] = 0;
          }
          drops[i]++;
        }
      }
      introRafId = requestAnimationFrame(tick);
    };
    introRafId = requestAnimationFrame(tick);
  }

  // Decode binary string left-to-right into "Cyber PowerHouse"
  if (titleEl) {
    const started = performance.now();
    const decodeDuration = 1050;
    const stepTitle = () => {
      if (introDismissed) return;
      const elapsed = performance.now() - started;
      const ratio = Math.min(1, elapsed / decodeDuration);
      const locked = Math.floor(ratio * targetTitle.length);
      let out = "";
      for (let i = 0; i < targetTitle.length; i++) {
        if (targetTitle[i] === " ") out += " ";
        else if (i < locked) out += targetTitle[i];
        else out += Math.random() > 0.5 ? "1" : "0";
      }
      titleEl.textContent = out;
      if (ratio < 1) {
        requestAnimationFrame(stepTitle);
      } else {
        titleEl.textContent = targetTitle;
        if (subEl) subEl.textContent = "Hybrid Security Command Center · Online";
      }
    };
    requestAnimationFrame(stepTitle);
  }

  introAutoTimer = setTimeout(dismissWelcomeIntro, 2400);
}

document.addEventListener("DOMContentLoaded", async () => {
  startWelcomeIntro(false);
  document.getElementById("intro-skip-btn")?.addEventListener("click", dismissWelcomeIntro);
  document.addEventListener("keydown", (e) => {
    if (!introDismissed && e.key === "Escape") dismissWelcomeIntro();
  });

  applyTheme(localStorage.getItem("cph_theme") || "dark");
  if (localStorage.getItem("cph_text_size") === "large") {
    document.body.classList.add("text-large");
    document.getElementById("set-text-size").value = "large";
  }
  const introChk = document.getElementById("set-intro-toggle");
  if (introChk) introChk.checked = localStorage.getItem("cph_intro_enabled") !== "false";

  try {
    const hResp = await fetch("/api/health");
    if (hResp.ok) {
      const h = await hResp.json();
      isServerlessMode = Boolean(h.serverless);
      maxUploadMb = h.max_upload_mb || (isServerlessMode ? 4 : 10);
      const modalLbl = document.querySelector('label[for="modal-file-input"]');
      if (modalLbl) modalLbl.textContent = `Upload .zip archive or source file (max ${maxUploadMb} MB)`;
      const nsLbl = document.getElementById("ns-upload-limit-lbl");
      if (nsLbl) nsLbl.textContent = `Upload a .zip archive or source file (max ${maxUploadMb} MB). Analyzed via AST & static rules only.`;
    }
  } catch {
    // Keep defaults if health check fails
  }

  // Wire drag-and-drop zones cleanly
  wireDropzone("empty-dropzone", "empty-file-input", "empty-file-chip", validateEmptyForm);
  wireDropzone("ov-dropzone", "ov-file-input", "ov-file-chip", validateOvQuickForm);
  wireDropzone("ns-dropzone", "ns-file-input", "ns-file-chip", validateNewScanForm);
  wireDropzone("ns-full-dropzone", "ns-full-file-input", "ns-full-file-chip", validateNewScanForm);
  wireDropzone("modal-dropzone", "modal-file-input", "modal-file-chip", validateModalForm);
  wireDropzone("modal-full-dropzone", "modal-full-file-input", "modal-full-file-chip", validateModalForm);

  renderStandbyReviewers();
  await refreshStatus();
  await refreshScansList();
  await refreshNotifications();

  // Sidebar & topbar navigation
  document.querySelectorAll(".nav-item[data-page]").forEach((b) =>
    b.addEventListener("click", () => switchPage(b.dataset.page))
  );
  document.getElementById("mobile-menu-btn")?.addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });
  document.getElementById("active-target-select")?.addEventListener("change", (e) => {
    if (e.target.value) loadScanIntoState(e.target.value);
  });

  // Topbar search
  const searchInput = document.getElementById("topbar-search-input");
  searchInput?.addEventListener("input", (e) => renderTopbarSearch(e.target.value));
  searchInput?.addEventListener("focus", (e) => {
    if (e.target.value.trim()) renderTopbarSearch(e.target.value);
  });
  document.addEventListener("click", (e) => {
    if (!e.target.closest(".topbar-search-wrap")) {
      document.getElementById("topbar-search-results")?.classList.add("hidden");
    }
  });

  document.getElementById("theme-toggle-btn")?.addEventListener("click", () => {
    const next = document.body.classList.contains("light-theme") ? "dark" : "light";
    applyTheme(next);
  });

  // Notifications popover
  document.getElementById("notif-bell-btn")?.addEventListener("click", () => {
    document.getElementById("notif-popover").classList.toggle("hidden");
  });
  document.getElementById("notif-mark-read")?.addEventListener("click", async () => {
    await fetch("/api/notifications/read", { method: "POST" });
    await refreshNotifications();
  });

  // Modals, page shortcuts, & Help drawer
  document.getElementById("topbar-new-scan")?.addEventListener("click", (e) => openScanModal(e.currentTarget));
  document.getElementById("reports-new-scan")?.addEventListener("click", () => switchPage("new-scan"));
  document.getElementById("live-start-btn")?.addEventListener("click", () => switchPage("new-scan"));
  document.getElementById("live-open-latest-btn")?.addEventListener("click", () => switchPage("results"));
  document.getElementById("empty-open-full-newscan")?.addEventListener("click", () => switchPage("new-scan"));
  document.getElementById("ov-full-newscan-btn")?.addEventListener("click", () => switchPage("new-scan"));
  document.getElementById("modal-open-full-btn")?.addEventListener("click", () => {
    closeScanModal();
    switchPage("new-scan");
  });
  document.getElementById("modal-close-btn")?.addEventListener("click", closeScanModal);
  document.getElementById("help-fab")?.addEventListener("click", () => document.getElementById("help-drawer").classList.toggle("hidden"));
  document.getElementById("help-close-btn")?.addEventListener("click", () => document.getElementById("help-drawer").classList.add("hidden"));
  document.getElementById("help-sec-link")?.addEventListener("click", () => {
    document.getElementById("help-drawer").classList.add("hidden");
    switchPage("security");
  });

  // Keyboard shortcuts: Ctrl+K search, / focuses chat, N opens New scan, G then R goes to Reports, Esc closes
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      searchInput?.focus();
      return;
    }
    if (e.key === "Escape") {
      if (!document.getElementById("scan-modal").classList.contains("hidden")) closeScanModal();
      document.getElementById("help-drawer").classList.add("hidden");
      document.getElementById("notif-popover").classList.add("hidden");
      document.getElementById("topbar-search-results")?.classList.add("hidden");
      return;
    }
    if (["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) return;
    if (e.key === "/") {
      e.preventDefault();
      document.getElementById("analyst-panel").classList.remove("hidden");
      document.getElementById("panel-input").focus();
    } else if (e.key.toLowerCase() === "n") {
      e.preventDefault();
      openScanModal();
    } else if (e.key.toLowerCase() === "g") {
      gKeyArmed = true;
      setTimeout(() => (gKeyArmed = false), 900);
    } else if (e.key.toLowerCase() === "r" && gKeyArmed) {
      gKeyArmed = false;
      switchPage("reports");
    }
  });

  // Modal tabs & validation
  document.querySelectorAll("[data-modal-tab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      modalTab = btn.dataset.modalTab;
      document.querySelectorAll("[data-modal-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll(".modal-tab-panel").forEach((p) => p.classList.add("hidden"));
      document.getElementById(`modal-panel-${modalTab}`)?.classList.remove("hidden");
      validateModalForm();
    })
  );
  ["modal-website-url", "modal-github-url", "modal-paste-code", "modal-full-url", "modal-full-github-url", "modal-consent"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", validateModalForm);
    document.getElementById(id)?.addEventListener("change", validateModalForm);
  });
  document.getElementById("modal-scan-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const fd = new FormData();
    fd.append("consent", document.getElementById("modal-consent").checked ? "true" : "false");
    if (modalTab === "website") {
      fd.append("mode", "website");
      fd.append("target_url", document.getElementById("modal-website-url").value);
      fd.append("verified_owner", document.getElementById("modal-verified-chk").checked ? "true" : "false");
    } else if (modalTab === "github") {
      fd.append("mode", "code");
      fd.append("github_url", document.getElementById("modal-github-url").value);
    } else if (modalTab === "upload") {
      fd.append("mode", "code");
      const f = getSelectedFile("modal-file-input");
      if (f) fd.append("file", f);
    } else if (modalTab === "full") {
      fd.append("mode", "full");
      fd.append("target_url", document.getElementById("modal-full-url").value);
      const f = getSelectedFile("modal-full-file-input");
      const gh = document.getElementById("modal-full-github-url").value.trim();
      if (f) fd.append("file", f);
      else if (gh) fd.append("github_url", gh);
    } else {
      fd.append("mode", "code");
      fd.append("pasted_filename", document.getElementById("modal-paste-filename").value);
      fd.append("pasted_code", document.getElementById("modal-paste-code").value);
    }
    launchScan(fd, "Assessment");
  });
  document.getElementById("modal-sample-app")?.addEventListener("click", () => runSample("vulnerable_app"));
  document.getElementById("modal-sample-site")?.addEventListener("click", () => runSample("vulnerable_site"));
  document.getElementById("modal-sample-full")?.addEventListener("click", () => runSample("full_sample"));

  // Dedicated New Scan page tabs & validation
  document.querySelectorAll("[data-ns-tab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      newScanTab = btn.dataset.nsTab;
      document.querySelectorAll("[data-ns-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll(".ns-tab-panel").forEach((p) => p.classList.add("hidden"));
      document.getElementById(`ns-panel-${newScanTab}`)?.classList.remove("hidden");
      validateNewScanForm();
    })
  );
  ["ns-website-url", "ns-verified-chk", "ns-github-url", "ns-paste-filename", "ns-paste-code", "ns-full-url", "ns-full-github-url", "ns-consent", "ns-deep-mode"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", validateNewScanForm);
    document.getElementById(id)?.addEventListener("change", validateNewScanForm);
  });
  document.getElementById("ns-deep-mode")?.addEventListener("change", async (e) => {
    const deep = e.target.checked;
    const estEl = document.getElementById("ns-token-est");
    if (!estEl) return;
    try {
      const r = await fetch(`/api/scan/estimate-tokens?mode=${encodeURIComponent(newScanTab === "website" ? "website" : newScanTab === "full" ? "full" : "code")}&deep_mode=${deep}`);
      if (r.ok) {
        const d = await r.json();
        estEl.textContent = d.ai_configured ? `~${d.estimated_tokens.toLocaleString()} tokens (${d.estimated_llm_calls} calls)` : "0 tokens (offline rule mode)";
      }
    } catch {
      estEl.textContent = deep ? "~3,600 tokens (Deep Mode)" : "~1,850 tokens (≤2 calls)";
    }
  });
  document.getElementById("ns-scan-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const fd = new FormData();
    fd.append("consent", document.getElementById("ns-consent").checked ? "true" : "false");
    fd.append("deep_mode", document.getElementById("ns-deep-mode")?.checked ? "true" : "false");
    let label = "Assessment";
    if (newScanTab === "website") {
      const urlVal = document.getElementById("ns-website-url").value;
      label = urlVal || "Website";
      fd.append("mode", "website");
      fd.append("target_url", urlVal);
      fd.append("verified_owner", document.getElementById("ns-verified-chk").checked ? "true" : "false");
    } else if (newScanTab === "github") {
      const ghVal = document.getElementById("ns-github-url").value;
      label = ghVal || "GitHub Repo";
      fd.append("mode", "code");
      fd.append("github_url", ghVal);
    } else if (newScanTab === "upload") {
      fd.append("mode", "code");
      const f = getSelectedFile("ns-file-input");
      if (f) {
        fd.append("file", f);
        label = f.name;
      }
    } else if (newScanTab === "full") {
      const urlVal = document.getElementById("ns-full-url").value;
      const f = getSelectedFile("ns-full-file-input");
      const gh = document.getElementById("ns-full-github-url").value.trim();
      label = `${urlVal} + ${f ? f.name : gh}`;
      fd.append("mode", "full");
      fd.append("target_url", urlVal);
      if (f) fd.append("file", f);
      else if (gh) fd.append("github_url", gh);
    } else {
      const fn = document.getElementById("ns-paste-filename").value || "app.py";
      label = fn;
      fd.append("mode", "code");
      fd.append("pasted_filename", fn);
      fd.append("pasted_code", document.getElementById("ns-paste-code").value);
    }
    launchScan(fd, label);
  });
  document.getElementById("ns-sample-app")?.addEventListener("click", () => runSample("vulnerable_app"));
  document.getElementById("ns-sample-site")?.addEventListener("click", () => runSample("vulnerable_site"));
  document.getElementById("ns-sample-full")?.addEventListener("click", () => runSample("full_sample"));

  // Ownership verification helper on New Scan page
  document.getElementById("ns-verify-helper-toggle")?.addEventListener("click", () => {
    document.getElementById("ns-verify-helper")?.classList.toggle("hidden");
  });
  document.getElementById("ns-get-token-btn")?.addEventListener("click", async () => {
    const urlVal = document.getElementById("ns-website-url").value.trim();
    const out = document.getElementById("ns-verify-output");
    if (!urlVal) {
      out.textContent = "Enter a website URL first.";
      return;
    }
    const fd = new FormData();
    fd.append("target_url", urlVal);
    const r = await fetch("/api/ownership/token", { method: "POST", body: fd });
    const d = await r.json();
    if (!r.ok) {
      out.textContent = d.detail || "Unable to generate verification token.";
      return;
    }
    out.innerHTML =
      `<div>Meta tag: <code>${escapeHtml(d.meta_tag)}</code></div>` +
      `<div style="margin-top:4px;">Well-known file: <code>${escapeHtml(d.well_known_path)}</code> (content: <code>${escapeHtml(d.token)}</code>)</div>` +
      `<div style="margin-top:4px;">DNS TXT: <code>${escapeHtml(d.dns_txt)}</code></div>`;
  });
  document.getElementById("ns-check-verify-btn")?.addEventListener("click", async () => {
    const urlVal = document.getElementById("ns-website-url").value.trim();
    const out = document.getElementById("ns-verify-output");
    if (!urlVal) {
      out.textContent = "Enter a website URL first.";
      return;
    }
    out.textContent = "Checking ownership...";
    const fd = new FormData();
    fd.append("target_url", urlVal);
    const r = await fetch("/api/ownership/verify", { method: "POST", body: fd });
    const d = await r.json();
    if (!r.ok) {
      out.textContent = d.detail || "Verification check failed.";
      return;
    }
    if (d.verified) {
      document.getElementById("ns-verified-chk").checked = true;
      validateNewScanForm();
      out.innerHTML = `<span style="color:var(--sev-safe);">Verified via ${escapeHtml(d.method || "token")}.</span>`;
    } else {
      out.innerHTML = `<span style="color:var(--sev-medium);">Not verified yet. Add one of the proof methods above and retry.</span>`;
    }
  });

  // Empty Overview scan box & preview chat
  ["empty-url-input", "empty-consent"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", validateEmptyForm);
    document.getElementById(id)?.addEventListener("change", validateEmptyForm);
  });
  document.getElementById("empty-scan-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const fd = new FormData();
    fd.append("consent", document.getElementById("empty-consent").checked ? "true" : "false");
    const file = getSelectedFile("empty-file-input");
    if (file) {
      fd.append("mode", "code");
      fd.append("file", file);
    } else {
      fd.append("mode", "website");
      fd.append("target_url", document.getElementById("empty-url-input").value);
    }
    launchScan(fd, file ? file.name : "Target");
  });
  document.getElementById("empty-sample-app")?.addEventListener("click", () => runSample("vulnerable_app"));
  document.getElementById("empty-sample-site")?.addEventListener("click", () => runSample("vulnerable_site"));

  document.querySelectorAll("[data-preview-q]").forEach((b) =>
    b.addEventListener("click", () =>
      sendChat({ message: b.dataset.previewQ, logEl: document.getElementById("preview-chat-log"), scanIdOverride: null })
    )
  );
  document.getElementById("preview-chat-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("preview-chat-input");
    const q = inp.value.trim();
    if (!q) return;
    inp.value = "";
    sendChat({ message: q, logEl: document.getElementById("preview-chat-log"), scanIdOverride: null });
  });

  // Populated Overview Quick Scan & Analyst preview
  document.querySelectorAll("[data-ov-scan-tab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      ovScanTab = btn.dataset.ovScanTab;
      document.querySelectorAll("[data-ov-scan-tab]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("ov-scan-panel-url")?.classList.toggle("hidden", ovScanTab !== "url");
      document.getElementById("ov-scan-panel-upload")?.classList.toggle("hidden", ovScanTab !== "upload");
      validateOvQuickForm();
    })
  );
  ["ov-url-input", "ov-consent"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", validateOvQuickForm);
    document.getElementById(id)?.addEventListener("change", validateOvQuickForm);
  });
  document.getElementById("ov-quick-scan-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const fd = new FormData();
    fd.append("consent", document.getElementById("ov-consent").checked ? "true" : "false");
    if (ovScanTab === "upload") {
      const f = getSelectedFile("ov-file-input");
      if (!f) return;
      fd.append("mode", "code");
      fd.append("file", f);
      launchScan(fd, f.name);
    } else {
      const u = document.getElementById("ov-url-input").value;
      fd.append("mode", "website");
      fd.append("target_url", u);
      launchScan(fd, u || "Website");
    }
  });
  document.getElementById("ov-sample-app")?.addEventListener("click", () => runSample("vulnerable_app"));
  document.getElementById("ov-sample-site")?.addEventListener("click", () => runSample("vulnerable_site"));

  document.querySelectorAll("[data-ov-ask]").forEach((b) =>
    b.addEventListener("click", () =>
      sendChat({ message: b.dataset.ovAsk, logEl: document.getElementById("ov-analyst-log") })
    )
  );
  document.getElementById("ov-analyst-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("ov-analyst-input");
    const q = inp.value.trim();
    if (!q) return;
    inp.value = "";
    sendChat({ message: q, logEl: document.getElementById("ov-analyst-log") });
  });
  document.getElementById("ov-open-analyst-btn")?.addEventListener("click", () => switchPage("analyst"));

  // Populated Overview actions
  document.getElementById("ov-view-report")?.addEventListener("click", () => switchPage("results"));
  document.getElementById("ov-view-reports-btn")?.addEventListener("click", () => switchPage("reports"));
  document.getElementById("ov-view-all-findings")?.addEventListener("click", () => {
    switchPage("results");
    document.querySelector('[data-report-mode="expert"]')?.click();
    document.querySelector('[data-res-tab="expert"]')?.click();
  });
  document.getElementById("ov-reach-grade-a")?.addEventListener("click", () => {
    document.getElementById("analyst-panel").classList.remove("hidden");
    sendChat({
      message: "What steps will bring this target to Grade A?",
      logEl: document.getElementById("panel-messages"),
      stopBtn: document.getElementById("panel-stop-btn"),
      lang: document.getElementById("panel-lang").value,
    });
  });
  document.querySelectorAll("[data-ov-sev]").forEach((b) =>
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-ov-sev]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      ovSevFilter = b.dataset.ovSev;
      if (currentScan) renderOverviewFindingsList(currentScan);
    })
  );

  // Reports Hub filters & JSON Import
  ["rep-search", "rep-mode-filter", "rep-grade-filter"].forEach((id) => {
    document.getElementById(id)?.addEventListener("input", renderReportsTable);
    document.getElementById(id)?.addEventListener("change", renderReportsTable);
  });
  document.getElementById("rep-import-btn")?.addEventListener("click", () => {
    document.getElementById("rep-import-input")?.click();
  });
  document.getElementById("rep-import-input")?.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      if (!parsed || !parsed.scan_id || !Array.isArray(parsed.findings)) {
        showToast("Invalid Cyber PowerHouse JSON report file");
        return;
      }
      parsed._imported = true;
      if (isServerlessMode) saveServerlessScan(parsed);
      else importedScans[parsed.scan_id] = parsed;
      await refreshScansList(parsed.scan_id);
      showToast(`Imported report ${parsed.target_label || parsed.scan_id}`);
    } catch {
      showToast("Failed to parse JSON report");
    } finally {
      e.target.value = "";
    }
  });

  // Report mode tabs (Simple report | Expert report | Session scans)
  document.getElementById("res-back-reports-btn")?.addEventListener("click", () => switchPage("reports"));
  document.querySelectorAll("[data-report-mode]").forEach((b) =>
    b.addEventListener("click", () => {
      const mode = b.dataset.reportMode;
      if (mode === "history") {
        switchPage("reports");
        return;
      }
      document.querySelectorAll("[data-report-mode]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      document.getElementById("report-view-simple")?.classList.toggle("hidden", mode !== "simple");
      document.getElementById("report-view-expert")?.classList.toggle("hidden", mode !== "expert");
    })
  );
  document.getElementById("res-export-pdf-btn")?.addEventListener("click", () => {
    if (!currentScan) return;
    if (isStatelessScan(currentScan)) {
      downloadStatelessExport(currentScan, "pdf-simple");
      return;
    }
    window.open(`/api/scan/${currentScan.scan_id}/export/pdf?variant=simple`, "_blank");
  });
  document.getElementById("res-share-btn")?.addEventListener("click", () => {
    if (!currentScan) return;
    const summary = `Cyber PowerHouse Report: ${currentScan.target_label} — Grade ${currentScan.grade} (${currentScan.score}/100)\n${currentScan.grade_breakdown}`;
    navigator.clipboard?.writeText(summary);
    showToast("Copied report summary to clipboard");
  });

  // Results tabs & exports
  document.querySelectorAll("[data-res-tab]").forEach((b) =>
    b.addEventListener("click", () => {
      document.querySelectorAll("[data-res-tab]").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      document.querySelectorAll(".res-panel").forEach((p) => p.classList.add("hidden"));
      document.getElementById(`res-tab-${b.dataset.resTab}`)?.classList.remove("hidden");
    })
  );
  document.querySelectorAll("[data-export]").forEach((b) =>
    b.addEventListener("click", () => {
      if (!currentScan) return;
      if (isStatelessScan(currentScan)) {
        downloadStatelessExport(currentScan, b.dataset.export);
        return;
      }
      const id = currentScan.scan_id;
      const map = {
        "pdf-simple": `/api/scan/${id}/export/pdf?variant=simple`,
        "pdf-expert": `/api/scan/${id}/export/pdf?variant=expert`,
        json: `/api/scan/${id}/export/json`,
        sarif: `/api/scan/${id}/export/sarif`,
        markdown: `/api/scan/${id}/export/markdown`,
        sbom: `/api/scan/${id}/export/sbom`,
        patch: `/api/scan/${id}/export/patch`,
      };
      if (map[b.dataset.export]) window.open(map[b.dataset.export], "_blank");
    })
  );

  document.querySelectorAll("[data-role-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!currentScan) return;
      const role = btn.dataset.roleView;
      document.querySelectorAll("[data-role-view]").forEach((x) => x.classList.toggle("btn-primary", x === btn));
      const rv = currentScan.simple_report?.role_views?.[role];
      const head = document.getElementById("res-exec-headline");
      const body = document.getElementById("res-exec-body");
      const ul = document.getElementById("res-role-focus");
      if (!rv || !head || !body || !ul) return;
      head.textContent = rv.title;
      body.textContent = role === "executive" && currentScan.ai_summary ? currentScan.ai_summary : rv.summary;
      if (rv.focus?.length) {
        ul.innerHTML = rv.focus.map((item) => `<li>${escapeHtml(item)}</li>`).join("");
        ul.classList.remove("hidden");
      } else {
        ul.classList.add("hidden");
      }
    });
  });

  document.getElementById("diff-run-btn")?.addEventListener("click", async () => {
    const baseId = document.getElementById("diff-base-select")?.value;
    const currId = document.getElementById("diff-curr-select")?.value;
    const outEl = document.getElementById("diff-output");
    if (!baseId || !currId || !outEl) return;
    outEl.textContent = "Computing scan delta...";
    let data = null;
    if (isServerlessMode || importedScans[baseId] || importedScans[currId]) {
      const bObj = importedScans[baseId] || getServerlessScans().find((x) => x.scan_id === baseId);
      const cObj = importedScans[currId] || getServerlessScans().find((x) => x.scan_id === currId);
      if (bObj && cObj) {
        const r = await fetch("/api/scans/diff", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ baseline: bObj, current: cObj }),
        });
        if (r.ok) data = await r.json();
      }
    } else {
      const r = await fetch(`/api/scans/diff?baseline_id=${encodeURIComponent(baseId)}&current_id=${encodeURIComponent(currId)}`);
      if (r.ok) data = await r.json();
    }
    if (!data) {
      outEl.textContent = "Could not compare selected scans.";
      return;
    }
    const deltaSign = data.score_delta >= 0 ? "+" : "";
    outEl.innerHTML = `
      <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:6px;">
        <span class="sev ${data.score_delta >= 0 ? "sev-Safe" : "sev-Critical"}">Score ${data.score_before} → ${data.score_after} (${deltaSign}${data.score_delta})</span>
        <span class="sev sev-Safe">${data.fixed.length} Fixed</span>
        <span class="sev sev-High">${data.new.length} New</span>
        <span class="sev sev-Critical">${data.regressed.length} Regressed</span>
      </div>
      <div class="muted">${data.unchanged_count} unchanged findings across ${escapeHtml(data.baseline_target)} → ${escapeHtml(data.current_target)}.</div>
    `;
  });

  document.getElementById("res-verify-fixes-btn")?.addEventListener("click", async () => {
    if (!currentScan) return;
    const panel = document.getElementById("res-verify-panel");
    if (!panel) return;
    panel.classList.remove("hidden");
    panel.textContent = "Applying safe fix diffs in isolated temp copy and re-scanning...";
    const fd = new FormData();
    if (isStatelessScan(currentScan)) fd.append("baseline_result_json", JSON.stringify(currentScan));
    else fd.append("baseline_scan_id", currentScan.scan_id);
    if ((currentScan.target_label || "").includes("vulnerable_app")) {
      fd.append("sample_target", "vulnerable_app");
    } else {
      fd.append("pasted_filename", "patch_check.py");
      fd.append("pasted_code", "# Fix verification check\n");
    }
    fd.append("apply_suggested_fixes", "true");
    const r = await fetch("/api/scan/verify-fixes", { method: "POST", body: fd });
    if (!r.ok) {
      const err = await r.json().catch(() => ({ detail: "Verification failed" }));
      panel.textContent = err.detail || "Could not verify fixes.";
      return;
    }
    const res = await r.json();
    const sign = res.score_delta >= 0 ? "+" : "";
    panel.innerHTML = `
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
        <strong>Fix &amp; Verify Result: ${res.before_score} (${escapeHtml(res.before_grade)}) → ${res.after_score} (${escapeHtml(res.after_grade)}) [${sign}${res.score_delta}]</strong>
        <span class="sev sev-Safe">${res.resolved_count} Resolved · ${res.remaining.length} Remaining</span>
      </div>
    `;
  });
  document.getElementById("res-copy-badge")?.addEventListener("click", async () => {
    if (!currentScan) return;
    if (isStatelessScan(currentScan)) {
      const r = await fetch("/api/scan/badge.svg", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(currentScan),
      });
      if (r.ok) {
        const svg = await r.text();
        navigator.clipboard?.writeText(svg);
        showToast("Copied badge SVG");
      }
      return;
    }
    navigator.clipboard?.writeText(`![Cyber PowerHouse](${window.location.origin}/api/scan/${currentScan.scan_id}/badge.svg)`);
    showToast("Copied README badge");
  });
  document.getElementById("res-rescan-btn")?.addEventListener("click", async () => {
    if (!currentScan) return;
    if (isStatelessScan(currentScan)) {
      const r = await fetch("/api/scan/rescan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(currentScan),
      });
      if (r.ok) {
        const updated = await r.json();
        if (currentScan._imported) {
          updated._imported = true;
          importedScans[updated.scan_id] = updated;
        } else {
          saveServerlessScan(updated);
        }
        await refreshScansList(updated.scan_id);
        showToast("Re-scan updated");
      }
      return;
    }
    const r = await fetch(`/api/scans/${currentScan.scan_id}/rescan`, { method: "POST" });
    if (r.ok) {
      await refreshScansList(currentScan.scan_id);
      showToast("Re-scan updated");
    }
  });
  document.getElementById("res-retry-ai")?.addEventListener("click", async () => {
    if (!currentScan) return;
    if (isStatelessScan(currentScan)) {
      const r = await fetch("/api/scan/retry-ai", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(currentScan),
      });
      if (r.ok) {
        const updated = await r.json();
        if (currentScan._imported) {
          updated._imported = true;
          importedScans[updated.scan_id] = updated;
        } else {
          saveServerlessScan(updated);
        }
        await refreshScansList(updated.scan_id);
      }
      return;
    }
    const r = await fetch(`/api/scan/${currentScan.scan_id}/retry-ai`, { method: "POST" });
    if (r.ok) await refreshScansList(currentScan.scan_id);
  });

  // Panel & Full-page Ask the analyst
  document.getElementById("mobile-open-chat")?.addEventListener("click", () => document.getElementById("analyst-panel").classList.remove("hidden"));
  document.getElementById("panel-close-btn")?.addEventListener("click", () => document.getElementById("analyst-panel").classList.add("hidden"));
  document.getElementById("panel-clear-ctx")?.addEventListener("click", () => {
    attachedFinding = null;
    updateAnalystChips();
  });
  document.getElementById("panel-stop-btn")?.addEventListener("click", () => activeStreamAbort?.abort());
  document.getElementById("full-analyst-stop")?.addEventListener("click", () => activeStreamAbort?.abort());
  document.getElementById("panel-eli5-btn")?.addEventListener("click", () =>
    sendChat({
      message: "Explain the most urgent finding simply.",
      logEl: document.getElementById("panel-messages"),
      stopBtn: document.getElementById("panel-stop-btn"),
      lang: document.getElementById("panel-lang").value,
      explainSimple: true,
    })
  );
  document.getElementById("panel-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("panel-input");
    const q = inp.value.trim();
    if (!q) return;
    inp.value = "";
    sendChat({
      message: q,
      logEl: document.getElementById("panel-messages"),
      stopBtn: document.getElementById("panel-stop-btn"),
      lang: document.getElementById("panel-lang").value,
    });
  });
  document.getElementById("full-analyst-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const inp = document.getElementById("full-analyst-input");
    const q = inp.value.trim();
    if (!q) return;
    inp.value = "";
    sendChat({
      message: q,
      logEl: document.getElementById("full-analyst-messages"),
      stopBtn: document.getElementById("full-analyst-stop"),
      lang: document.getElementById("full-analyst-lang").value,
    });
  });

  // Settings category navigation & controls
  document.querySelectorAll("[data-settings-cat]").forEach((btn) =>
    btn.addEventListener("click", () => {
      const cat = btn.dataset.settingsCat;
      document.querySelectorAll("[data-settings-cat]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.querySelectorAll("[data-settings-section]").forEach((sec) => {
        sec.classList.toggle("hidden", cat !== "all" && sec.dataset.settingsSection !== cat);
      });
    })
  );

  document.getElementById("set-theme")?.addEventListener("change", (e) => applyTheme(e.target.value));
  document.getElementById("set-lang")?.addEventListener("change", (e) => {
    localStorage.setItem("cph_lang", e.target.value);
    document.getElementById("panel-lang").value = e.target.value;
    document.getElementById("full-analyst-lang").value = e.target.value;
  });
  document.getElementById("set-text-size")?.addEventListener("change", (e) => {
    document.body.classList.toggle("text-large", e.target.value === "large");
    localStorage.setItem("cph_text_size", e.target.value);
  });
  document.getElementById("set-intro-toggle")?.addEventListener("change", (e) => {
    localStorage.setItem("cph_intro_enabled", e.target.checked ? "true" : "false");
  });
  document.getElementById("set-replay-intro")?.addEventListener("click", () => {
    startWelcomeIntro(true);
  });
  async function runTierTest(tier) {
    const out = document.getElementById("set-test-result");
    out.textContent = `Testing ${tier}...`;
    const fd = new FormData();
    fd.append("tier", tier);
    const resp = await fetch("/api/status/test-llm", { method: "POST", body: fd });
    const d = await resp.json();
    out.textContent = d.ok ? `Connected (${d.provider} / ${d.model})` : `Failed: ${d.error}`;
    out.style.color = d.ok ? "var(--sev-safe)" : "var(--sev-critical)";
    await refreshStatus();
  }
  document.getElementById("set-test-llm")?.addEventListener("click", () => runTierTest("main"));
  document.getElementById("set-test-fallback")?.addEventListener("click", () => runTierTest("fallback"));
  document.getElementById("set-test-second")?.addEventListener("click", () => runTierTest("second"));

  // Security & ethics print + TOC mobile select + active section highlight
  document.getElementById("sec-print-btn")?.addEventListener("click", () => window.print());
  document.getElementById("sec-toc-select")?.addEventListener("change", (e) => {
    const target = document.querySelector(e.target.value);
    if (target) target.scrollIntoView({ behavior: "smooth" });
  });
  const secLinks = [...document.querySelectorAll(".sec-toc a")];
  if (secLinks.length && "IntersectionObserver" in window) {
    const obs = new IntersectionObserver(
      (entries) => {
        entries.forEach((en) => {
          if (en.isIntersecting) {
            secLinks.forEach((a) => a.classList.toggle("active", a.getAttribute("href") === `#${en.target.id}`));
          }
        });
      },
      { rootMargin: "-20% 0px -65% 0px" }
    );
    document.querySelectorAll(".sec-doc-col section[id]").forEach((s) => obs.observe(s));
  }

  // Scan console controls
  document.getElementById("ov-console-live-btn")?.addEventListener("click", () => switchPage("live"));
  document.getElementById("ov-console-toggle")?.addEventListener("click", (e) => {
    const exp = document.getElementById("ov-console-expanded");
    const hidden = exp.classList.toggle("hidden");
    e.target.textContent = hidden ? "Expand" : "Collapse";
  });
  document.getElementById("console-pause-btn")?.addEventListener("click", (e) => {
    consolePaused = !consolePaused;
    e.target.textContent = consolePaused ? "Resume" : "Pause";
    if (!consolePaused && consoleBuffer.length) {
      const liveBody = document.getElementById("live-console-body");
      const autoScroll = document.getElementById("console-autoscroll")?.checked ?? true;
      consoleBuffer.forEach((entry) => appendConsoleLineTo(liveBody, entry, autoScroll));
      consoleBuffer = [];
    }
  });
  document.getElementById("console-copy-btn")?.addEventListener("click", () => {
    navigator.clipboard?.writeText(consolePlainLines.join("\n"));
    showToast("Copied scan log");
  });
  document.getElementById("console-clear-btn")?.addEventListener("click", () => {
    document.getElementById("live-console-body").textContent = "";
    consolePlainLines = [];
  });
  const liveBodyEl = document.getElementById("live-console-body");
  liveBodyEl?.addEventListener("scroll", () => {
    const atBottom = liveBodyEl.scrollHeight - liveBodyEl.scrollTop - liveBodyEl.clientHeight < 24;
    const chk = document.getElementById("console-autoscroll");
    const jumpBtn = document.getElementById("console-jump-btn");
    if (!atBottom) {
      if (chk) chk.checked = false;
      jumpBtn?.classList.remove("hidden");
    } else {
      jumpBtn?.classList.add("hidden");
    }
  });
  document.getElementById("console-jump-btn")?.addEventListener("click", () => {
    if (liveBodyEl) liveBodyEl.scrollTop = liveBodyEl.scrollHeight;
    const chk = document.getElementById("console-autoscroll");
    if (chk) chk.checked = true;
    document.getElementById("console-jump-btn")?.classList.add("hidden");
  });
  document.getElementById("set-clear-history")?.addEventListener("click", async () => {
    if (!window.confirm("Clear all scans, notifications, and cached AI explanations for this session?")) return;
    Object.keys(importedScans).forEach((k) => delete importedScans[k]);
    if (isServerlessMode) {
      clearServerlessScans();
    } else {
      await fetch("/api/scans", { method: "DELETE" });
    }
    await refreshScansList();
    await refreshNotifications();
    showToast("Session history cleared");
  });

  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (SpeechRec) {
    document.getElementById("set-voice-row")?.classList.remove("hidden");
    const wireVoice = (btnId, inputId, langId) => {
      const btn = document.getElementById(btnId);
      if (!btn) return;
      btn.classList.remove("hidden");
      btn.addEventListener("click", () => {
        if (!document.getElementById("set-voice-toggle").checked) return;
        const rec = new SpeechRec();
        rec.lang = document.getElementById(langId).value === "ur" ? "ur-PK" : "en-US";
        rec.onresult = (ev) => {
          document.getElementById(inputId).value = ev.results[0][0].transcript;
          document.getElementById(inputId).focus();
        };
        rec.start();
      });
    };
    wireVoice("panel-voice-btn", "panel-input", "panel-lang");
    wireVoice("full-analyst-voice-btn", "full-analyst-input", "full-analyst-lang");
  }
});
