export function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function showToast(msg) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.add("hidden"), 3000);
}

export function sevBadge(sev) {
  const safe = escapeHtml(sev || "Info");
  return `<span class="sev sev-${safe}">${safe}</span>`;
}

/**
 * Safely render basic markdown (fenced code blocks with Copy button, inline code, bold)
 * after escaping all raw HTML.
 */
export function renderMarkdownSafe(raw) {
  const escaped = escapeHtml(raw || "");
  const codeBlocks = [];
  let text = escaped.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_m, _lang, code) => {
    const idx = codeBlocks.length;
    codeBlocks.push(
      `<div class="code-wrap"><button type="button" class="code-copy-btn">Copy</button><pre class="code-block"><code>${code}</code></pre></div>`
    );
    return `@@CODEBLOCK_${idx}@@`;
  });

  text = text.replace(/`([^`]+)`/g, "<code>$1</code>");
  text = text.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  text = text.replace(/\n/g, "<br>");

  codeBlocks.forEach((html, idx) => {
    text = text.replace(`@@CODEBLOCK_${idx}@@`, html);
  });
  return text;
}

export function wireCodeCopyButtons(container) {
  container.querySelectorAll(".code-copy-btn").forEach((btn) => {
    if (btn.dataset.wired) return;
    btn.dataset.wired = "1";
    btn.addEventListener("click", () => {
      const codeEl = btn.parentElement?.querySelector("code");
      if (codeEl) {
        navigator.clipboard?.writeText(codeEl.textContent || "");
        btn.textContent = "Copied";
        setTimeout(() => (btn.textContent = "Copy"), 1500);
      }
    });
  });
}

export function formatBytes(bytes) {
  if (!bytes || bytes < 1024) return `${bytes || 0} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const REVIEWER_DEFS = [
  { name: "ReconMapper", display: "Surface mapper", initial: "Mapping pages, forms, scripts, and exposed files..." },
  { name: "TransportAndCookieAnalyst", display: "Cookie and TLS reviewer", initial: "Checking TLS, security headers, and every cookie..." },
  { name: "CodeInspector", display: "Code reviewer", initial: "Inspecting source code, DOM sinks, and AI prompt paths..." },
  { name: "SecretsAndSupplyChain", display: "Secrets and dependencies", initial: "Scanning for leaked keys and vulnerable dependencies..." },
  { name: "InfraAndThreatHunter", display: "Infrastructure and malware", initial: "Reviewing containers, IaC, DNS, and threat signatures..." },
  { name: "AuthPrivacyCompliance", display: "Login and privacy reviewer", initial: "Checking login forms, CSRF, PII logs, and privacy..." },
];

export const REVIEWER_ICONS = {
  ReconMapper: {
    color: "#38BDF8",
    bg: "rgba(56, 189, 248, 0.14)",
    svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/></svg>',
  },
  TransportAndCookieAnalyst: {
    color: "#00D9FF",
    bg: "rgba(0, 217, 255, 0.14)",
    svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  },
  CodeInspector: {
    color: "#FF4D61",
    bg: "rgba(255, 77, 97, 0.14)",
    svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>',
  },
  SecretsAndSupplyChain: {
    color: "#FFB547",
    bg: "rgba(255, 181, 71, 0.14)",
    svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.8 12.2L20 3M16 7l3 3"/></svg>',
  },
  InfraAndThreatHunter: {
    color: "#19D38C",
    bg: "rgba(25, 211, 140, 0.14)",
    svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><circle cx="7" cy="7.5" r="1"/><circle cx="7" cy="16.5" r="1"/></svg>',
  },
  AuthPrivacyCompliance: {
    color: "#818CF8",
    bg: "rgba(129, 140, 248, 0.14)",
    svg: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 4-6 8-6s8 2 8 6"/></svg>',
  },
};
