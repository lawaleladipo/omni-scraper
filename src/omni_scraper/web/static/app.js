/* Omni-Scraper v1.0 Command Center Client — Zero-Dependency, CSP-Safe, XSS-Hardened */
(function () {
  "use strict";

  let activeEventSource = null;
  let currentJobId = null;
  let turnstileEnabled = false;
  let turnstileSiteKey = "";
  let scanWidgetId = undefined;
  let scanTurnstileToken = "";
  let tfWidgetId = undefined;
  let tfTurnstileToken = "";

  function renderTurnstileSurfaces() {
    if (!turnstileEnabled || !turnstileSiteKey || !window.turnstile) return;
    const theme = document.body.classList.contains("light") ? "light" : "dark";
    if (document.getElementById("omni-turnstile-widget") && scanWidgetId === undefined) {
      scanWidgetId = window.turnstile.render("#omni-turnstile-widget", {
        sitekey: turnstileSiteKey,
        action: "run_scan",
        theme: theme,
        callback: (tok) => { scanTurnstileToken = tok || ""; },
        "expired-callback": () => { scanTurnstileToken = ""; },
        "error-callback": () => { scanTurnstileToken = ""; },
      });
    }
    if (document.getElementById("tf-turnstile-widget") && tfWidgetId === undefined) {
      tfWidgetId = window.turnstile.render("#tf-turnstile-widget", {
        sitekey: turnstileSiteKey,
        action: "threat_lookup",
        theme: theme,
        callback: (tok) => { tfTurnstileToken = tok || ""; },
        "expired-callback": () => { tfTurnstileToken = ""; },
        "error-callback": () => { tfTurnstileToken = ""; },
      });
    }
  }

  function resetScanTurnstile() {
    scanTurnstileToken = "";
    if (scanWidgetId !== undefined && window.turnstile) {
      try { window.turnstile.reset(scanWidgetId); } catch (_) {}
    }
  }

  function resetTfTurnstile() {
    tfTurnstileToken = "";
    if (tfWidgetId !== undefined && window.turnstile) {
      try { window.turnstile.reset(tfWidgetId); } catch (_) {}
    }
  }

  async function loadPublicConfig() {
    try {
      const cfg = await apiJson("/api/v1/config/public");
      turnstileEnabled = Boolean(cfg.data.turnstile_enabled && cfg.data.turnstile_site_key);
      turnstileSiteKey = cfg.data.turnstile_site_key || "";
      if (turnstileEnabled) {
        const bar = document.getElementById("turnstile-bar");
        if (bar) bar.classList.remove("hidden");
        window.onOmniTurnstileLoad = renderTurnstileSurfaces;
        const s = document.createElement("script");
        s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=onOmniTurnstileLoad&render=explicit";
        s.async = true;
        s.defer = true;
        document.head.appendChild(s);
      }
    } catch (_) {}
  }

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function badge(sev) {
    const s = String(sev || "info").toLowerCase();
    return `<span class="badge badge-${esc(s)}">${esc(s)}</span>`;
  }

  async function apiJson(path, options = {}) {
    const resp = await fetch(path, options);
    const body = await resp.json().catch(() => ({ ok: false, error: { message: `HTTP ${resp.status}` } }));
    if (!resp.ok || !body.ok) {
      const msg = (body.error && body.error.message) || `Request failed (HTTP ${resp.status})`;
      throw new Error(msg);
    }
    return body;
  }

  // --- Theme & Tabs ---
  const themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      document.body.classList.toggle("light");
    });
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab").forEach((t) => {
      const match = t.dataset.tab === tabName;
      t.classList.toggle("active", match);
      t.setAttribute("aria-selected", match ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tabName}`);
    });
  }

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll(".chip[data-jump]").forEach((chip) => {
    chip.addEventListener("click", () => {
      switchTab(chip.dataset.jump);
      const panel = document.getElementById(`tab-${chip.dataset.jump}`);
      if (panel) panel.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });

  // --- Universal OSINT Omnibar Auto-Classifier ---
  function classifyOmnibar(raw) {
    const v = (raw || "").trim();
    if (!v) return { label: "AUTO", scanType: "individual", opts: {} };
    if (/^[a-fA-F0-9]{64}$/.test(v)) return { label: "SHA-256", scanType: "threat_intel", opts: { indicator_type: "sha256" } };
    if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) return { label: "EMAIL", scanType: "individual", opts: { email: v } };
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(v) || v.includes(":")) return { label: "PUBLIC IP", scanType: "infrastructure", opts: {} };
    if (/^\+[1-9]\d{6,15}$/.test(v.replace(/[\s()-]/g, ""))) return { label: "PHONE", scanType: "individual", opts: { phone: v } };
    if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(v) && !v.includes(" ")) return { label: "DOMAIN", scanType: "organization", opts: { include_brand_radar: true } };
    if (v.length > 45 || v.includes(" ")) return { label: "PII / TEXT", scanType: "pii_scan", opts: { content: v } };
    return { label: "USERNAME", scanType: "individual", opts: { username: v } };
  }

  const omnibarInput = document.getElementById("omnibar-input");
  const omnibarType = document.getElementById("omnibar-type");
  const omnibarForm = document.getElementById("form-omnibar");
  if (omnibarInput && omnibarType) {
    omnibarInput.addEventListener("input", () => {
      omnibarType.textContent = classifyOmnibar(omnibarInput.value).label;
    });
  }
  if (omnibarForm && omnibarInput) {
    omnibarForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const raw = omnibarInput.value.trim();
      if (!raw) return;
      const detected = classifyOmnibar(raw);
      try {
        await startScan(detected.scanType, raw, { ...detected.opts, redact: true });
      } catch (err) {
        alert(err.message);
      }
    });
  }

  let latestScanPayload = null;
  const rawToggleBtn = document.getElementById("btn-toggle-raw");
  if (rawToggleBtn) {
    rawToggleBtn.addEventListener("click", () => {
      const rawPre = document.getElementById("raw-json-view");
      const structDiv = document.getElementById("structured-view");
      const showingRaw = !rawPre.classList.contains("hidden");
      rawPre.classList.toggle("hidden", showingRaw);
      structDiv.classList.toggle("hidden", !showingRaw);
      rawToggleBtn.textContent = showingRaw ? "Pretty-print JSON" : "Structured View";
      if (!showingRaw && latestScanPayload) {
        rawPre.textContent = JSON.stringify(latestScanPayload, null, 2);
      }
    });
  }

  function updateRiskMeter(score, sev) {
    const fill = document.getElementById("risk-meter-fill");
    if (!fill) return;
    const pct = Math.max(4, Math.min(100, Number(score) || 0));
    fill.style.width = `${pct}%`;
    const colorMap = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#38bdf8", info: "#22c55e" };
    fill.style.background = colorMap[String(sev || "info").toLowerCase()] || "#22c55e";
  }

  // --- Health & Golden Signals Telemetry ---
  async function refreshTelemetry() {
    try {
      const health = await apiJson("/api/health");
      const pill = document.getElementById("health-pill");
      if (pill) {
        const label = health.data.tor_socks_reachable ? "Operational · Tor Ready" : "Operational · 16 Free Feeds";
        pill.innerHTML = `<span class="status-dot"></span><span>${esc(label)}</span>`;
      }
      const aiKpi = document.getElementById("kpi-ai");
      if (aiKpi && health.data.providers) aiKpi.textContent = health.data.providers.ai_llm_provider;

      try {
        const met = await apiJson("/api/v1/metrics");
        const gs = met.data.golden_signals;
        const p95El = document.getElementById("kpi-p95");
        const cacheEl = document.getElementById("kpi-cache");
        const qEl = document.getElementById("kpi-queue");
        if (p95El) p95El.textContent = `${gs.latency_ms.p95} ms`;
        if (cacheEl) cacheEl.textContent = `${Math.round((met.data.cache.hit_rate || 0) * 100)}%`;
        if (qEl) qEl.textContent = String(gs.saturation.queue.queue_depth || 0);
        const pre = document.getElementById("metrics-json");
        if (pre) pre.textContent = JSON.stringify(met.data, null, 2);
      } catch (_) {
        const pre = document.getElementById("metrics-json");
        if (pre) pre.textContent = "Telemetry metrics require authentication in production mode.";
      }
    } catch (err) {
      const pill = document.getElementById("health-pill");
      if (pill) pill.textContent = "Health Check Degraded";
    }
  }

  // --- Browser-Side Zero-Knowledge SHA-1 k-Anonymity Password Check ---
  async function sha1UpperHex(text) {
    const encoded = new TextEncoder().encode(text);
    const buf = await crypto.subtle.digest("SHA-1", encoded);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
      .toUpperCase();
  }

  const pwForm = document.getElementById("form-password-check");
  if (pwForm) {
    pwForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("pw-input");
      const out = document.getElementById("pw-result");
      const pw = input.value || "";
      if (!pw) return;
      out.classList.remove("hidden");
      out.textContent = "Hashing locally with WebCrypto SHA-1 (zero plaintext sent)…";
      try {
        if (window.crypto && window.crypto.subtle) {
          const fullHash = await sha1UpperHex(pw);
          const prefix = fullHash.slice(0, 5);
          const suffix = fullHash.slice(5);
          const res = await apiJson("/api/v1/tools/password-check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ sha1_prefix: prefix }),
          });
          const count = (res.data.suffixes && res.data.suffixes[suffix]) || 0;
          const pwned = count > 0;
          out.innerHTML = `
            <div class="row-between">
              <strong>${pwned ? "EXPOSED IN KNOWN BREACHES" : "NOT FOUND IN PWNED PASSWORDS"}</strong>
              ${badge(pwned ? "critical" : "ok")}
            </div>
            <p class="small muted">Mode: <code>browser_zero_knowledge_k_anonymity</code> · Sent SHA-1 Prefix: <code>${esc(prefix)}</code> · Plaintext transmitted: <strong>NO</strong></p>
            <p>${pwned
              ? `Observed <strong>${count.toLocaleString()}</strong> time(s) in known breach corpora. Rotate immediately and enable FIDO2/Passkey MFA.`
              : "Not observed in Pwned Passwords range results. Use a unique 16+ char passphrase in a password manager."}</p>
          `;
        } else {
          const res = await apiJson("/api/v1/tools/password-check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password: pw }),
          });
          const d = res.data;
          out.innerHTML = `
            <div class="row-between"><strong>${d.pwned ? "EXPOSED" : "CLEAN"}</strong> ${badge(d.severity)}</div>
            <p class="small">${esc(d.recommendation)}</p>
          `;
        }
      } catch (err) {
        out.innerHTML = `<span class="badge badge-high">Error</span> ${esc(err.message)}`;
      } finally {
        input.value = "";
      }
    });
  }

  // --- Live Scan Execution + SSE Streaming ---
  function appendSseLine(eventType, msg) {
    const log = document.getElementById("sse-log");
    if (!log) return;
    const line = document.createElement("div");
    const ts = new Date().toISOString().split("T")[1].slice(0, 8);
    line.innerHTML = `<span class="muted">[${ts}]</span> <strong>${esc(eventType)}</strong> ${esc(msg)}`;
    log.appendChild(line);
    log.scrollTop = log.scrollHeight;
  }

  function renderAiAnalysis(ai) {
    const panel = document.getElementById("ai-panel");
    const fbRow = document.getElementById("ai-feedback-row");
    if (!panel) return;
    if (!ai) {
      panel.textContent = "No AI analysis available yet.";
      return;
    }
    const stepsHtml = (ai.remediation_steps || [])
      .map(
        (s) => `
        <li>
          <strong>[${esc(s.priority)}] ${esc(s.action)}</strong><br>
          <span class="small muted">${esc(s.rationale)}</span>
          ${s.source_url ? `<div><a class="small" href="${esc(s.source_url)}" target="_blank" rel="noopener noreferrer">Verified Reference &nearr;</a></div>` : ""}
        </li>`
      )
      .join("");
    const uncHtml = (ai.uncertainties || []).map((u) => `<li class="small muted">${esc(u)}</li>`).join("");
    const flagsHtml = (ai.guardrail_flags || []).length
      ? `<p class="small"><span class="badge badge-medium">Guardrails</span> ${esc(ai.guardrail_flags.join(", "))}</p>`
      : "";
    panel.innerHTML = `
      <div class="row-between">
        <strong>Risk Score: ${esc(ai.risk_score)}/100</strong>
        ${badge(ai.severity)}
      </div>
      <p style="margin:8px 0;">${esc(ai.executive_summary)}</p>
      <p class="small muted"><strong>Attack Path:</strong> ${esc(ai.attack_path_summary)}</p>
      ${flagsHtml}
      <h4 style="margin:10px 0 4px;">Grounded Remediation Steps</h4>
      <ol style="margin:0;padding-left:18px;display:flex;flex-direction:column;gap:8px;">${stepsHtml || "<li>No urgent remediation required.</li>"}</ol>
      ${uncHtml ? `<h4 style="margin:10px 0 4px;">Telemetry Boundaries</h4><ul style="margin:0;padding-left:18px;">${uncHtml}</ul>` : ""}
      <p class="small muted" style="margin-top:10px;">Engine: <code>${esc(ai.ai_meta && ai.ai_meta.provider)}</code> · Model: <code>${esc(ai.ai_meta && ai.ai_meta.model)}</code> (${esc(ai.ai_meta && ai.ai_meta.latency_ms)} ms)</p>
    `;
    if (fbRow) fbRow.classList.remove("hidden");
  }

  function renderFindings(findings) {
    const tbody = document.getElementById("findings-tbody");
    if (!tbody) return;
    if (!findings || !findings.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">No exposure findings discovered in this scan.</td></tr>';
      return;
    }
    tbody.innerHTML = findings
      .map(
        (f) => `
      <tr>
        <td>${badge(f.severity)}</td>
        <td><code>${esc(f.category)}</code></td>
        <td><code>${esc(f.collector)}</code></td>
        <td>
          ${esc(f.title)}
          ${f.source_url ? `<div><a class="small" href="${esc(f.source_url)}" target="_blank" rel="noopener noreferrer">Source &nearr;</a></div>` : ""}
        </td>
        <td><code>${esc(f.normalized_value)}</code></td>
        <td><span class="small muted">${esc(f.confidence)}</span></td>
      </tr>`
      )
      .join("");
  }

  async function loadScanDetails(jobId) {
    currentJobId = jobId;
    const ws = document.getElementById("scan-workspace");
    ws.classList.remove("hidden");
    document.getElementById("export-md").href = `/api/v1/scans/${encodeURIComponent(jobId)}/export?format=markdown`;
    document.getElementById("export-csv").href = `/api/v1/scans/${encodeURIComponent(jobId)}/export?format=csv`;
    document.getElementById("export-json").href = `/api/v1/scans/${encodeURIComponent(jobId)}/export?format=json`;
    const res = await apiJson(`/api/v1/scans/${encodeURIComponent(jobId)}`);
    latestScanPayload = res.data;
    const job = res.data.job;
    document.getElementById("scan-title").textContent = `${job.id} (${job.scan_type})`;
    document.getElementById("scan-meta").textContent = `${job.target} · ${job.status} · risk ${job.risk_score}/100`;
    updateRiskMeter(job.risk_score, job.severity);
    renderFindings(res.data.findings);
    renderAiAnalysis(job.ai_analysis);
  }

  async function startScan(scanType, target, options = {}, attestation = null) {
    if (activeEventSource) {
      activeEventSource.close();
      activeEventSource = null;
    }
    const ws = document.getElementById("scan-workspace");
    ws.classList.remove("hidden");
    document.getElementById("sse-log").innerHTML = "";
    document.getElementById("ai-panel").textContent = "Streaming live collectors…";
    document.getElementById("findings-tbody").innerHTML = '<tr><td colspan="6" class="muted">Collecting telemetry…</td></tr>';
    document.getElementById("ai-feedback-row").classList.add("hidden");

    const idemKey = `ui_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`;
    const body = {
      scan_type: scanType,
      target: target,
      scope_attestation: attestation || "Authorized defensive OSINT self-check / organization assessment",
      options: options,
    };
    const headers = {
      "Content-Type": "application/json",
      "Idempotency-Key": idemKey,
    };
    if (turnstileEnabled && scanTurnstileToken) {
      headers["X-Turnstile-Token"] = scanTurnstileToken;
    }
    let res;
    try {
      res = await apiJson("/api/v1/scans", {
        method: "POST",
        headers: headers,
        body: JSON.stringify(body),
      });
    } finally {
      if (turnstileEnabled) resetScanTurnstile();
    }
    const job = res.data.job;
    currentJobId = job.id;
    document.getElementById("scan-title").textContent = `Scan ${job.id} (${job.scan_type})`;
    document.getElementById("scan-meta").textContent = `Target: ${job.target} · Status: ${job.status}`;
    document.getElementById("export-md").href = `/api/v1/scans/${encodeURIComponent(job.id)}/export?format=markdown`;
    document.getElementById("export-csv").href = `/api/v1/scans/${encodeURIComponent(job.id)}/export?format=csv`;
    document.getElementById("export-json").href = `/api/v1/scans/${encodeURIComponent(job.id)}/export?format=json`;
    ws.scrollIntoView({ behavior: "smooth", block: "start" });

    // Serverless mode completes inline — render immediately without waiting on cross-container SSE
    if (job.status === "completed") {
      latestScanPayload = res.data;
      updateRiskMeter(job.risk_score, job.severity);
      appendSseLine("scan_completed", `Risk ${job.risk_score}/100 · Completed inline`);
      renderFindings(res.data.findings || []);
      renderAiAnalysis(job.ai_analysis);
      refreshRecentScans();
      refreshTelemetry();
      return;
    }

    activeEventSource = new EventSource(res.data.stream_url);
    const events = ["scan_queued", "scan_started", "collector_started", "collector_completed", "finding_discovered", "scan_completed", "scan_failed"];
    events.forEach((evName) => {
      activeEventSource.addEventListener(evName, async (ev) => {
        const d = JSON.parse(ev.data || "{}");
        if (evName === "finding_discovered") {
          appendSseLine(evName, `[${d.severity}] ${d.title}`);
        } else if (evName === "scan_completed") {
          appendSseLine(evName, `Risk ${d.risk_score}/100 · ${d.findings_count} findings`);
          activeEventSource.close();
          await loadScanDetails(job.id);
          refreshRecentScans();
          refreshTelemetry();
        } else if (evName === "scan_failed") {
          appendSseLine(evName, d.error || "Failed");
          activeEventSource.close();
          await loadScanDetails(job.id);
        } else {
          appendSseLine(evName, d.collector || d.stage || d.status || "");
        }
      });
    });
  }

  // --- Wire Scan Forms ---
  document.getElementById("form-individual-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const email = document.getElementById("ind-email").value.trim();
    const username = document.getElementById("ind-username").value.trim();
    const phone = document.getElementById("ind-phone").value.trim();
    const target = email || username || phone;
    if (!target) {
      alert("Enter at least an email, username, or phone number.");
      return;
    }
    try {
      await startScan("individual", target, { email: email || null, username: username || null, phone: phone || null, redact: true });
    } catch (err) {
      alert(err.message);
    }
  });

  document.getElementById("form-org-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const domain = document.getElementById("org-domain").value.trim();
    const includeBrand = document.getElementById("org-include-brand").checked;
    try {
      await startScan("organization", domain, { include_brand_radar: includeBrand, redact: true });
    } catch (err) {
      alert(err.message);
    }
  });

  document.getElementById("staff-csv-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const text = await file.text();
    const matches = text.match(/[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}/g) || [];
    const unique = Array.from(new Set(matches.map((m) => m.toLowerCase())));
    document.getElementById("staff-emails").value = unique.join("\n");
  });

  document.getElementById("form-staff-audit").addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = document.getElementById("staff-emails").value;
    const emails = raw.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
    if (!emails.length) {
      alert("Paste or load at least one staff email address.");
      return;
    }
    try {
      await startScan("staff_audit", `${emails.length} staff email(s)`, { emails, redact: true });
    } catch (err) {
      alert(err.message);
    }
  });

  // Domain TXT Challenge & Verify
  const domVerifyBox = document.getElementById("domain-verify-result");
  document.getElementById("btn-gen-challenge").addEventListener("click", async () => {
    const dom = document.getElementById("verify-domain-input").value.trim();
    if (!dom) return;
    domVerifyBox.classList.remove("hidden");
    try {
      const res = await apiJson("/api/v1/domains/challenge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: dom }),
      });
      domVerifyBox.innerHTML = `<strong>DNS TXT Token:</strong> <code>${esc(res.data.verification_token)}</code><p class="small muted">${esc(res.data.instructions)}</p>`;
    } catch (err) {
      domVerifyBox.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  document.getElementById("form-domain-verify").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dom = document.getElementById("verify-domain-input").value.trim();
    domVerifyBox.classList.remove("hidden");
    try {
      const res = await apiJson("/api/v1/domains/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: dom }),
      });
      domVerifyBox.innerHTML = `${badge(res.data.verified ? "ok" : "medium")} ${esc(res.data.detail)}`;
    } catch (err) {
      domVerifyBox.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  document.getElementById("form-brand-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dom = document.getElementById("brand-domain").value.trim();
    const maxL = parseInt(document.getElementById("brand-max").value, 10) || 35;
    try {
      await startScan("brand", dom, { max_lookalikes: maxL });
    } catch (err) {
      alert(err.message);
    }
  });

  document.getElementById("form-infra-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const ip = document.getElementById("infra-ip").value.trim();
    try {
      await startScan("infrastructure", ip, {});
    } catch (err) {
      alert(err.message);
    }
  });

  document.getElementById("form-crawl-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = document.getElementById("crawl-url").value.trim();
    const maxPages = parseInt(document.getElementById("crawl-pages").value, 10) || 5;
    const useTor = document.getElementById("crawl-tor").checked;
    try {
      await startScan("darkweb_crawl", url, { max_pages: maxPages, max_depth: 1, use_tor: useTor, redact: true });
    } catch (err) {
      alert(err.message);
    }
  });

  // --- Instant PII/Secret Scanner & File Metadata Forensics ---
  document.getElementById("form-pii-scan").addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = document.getElementById("pii-text").value;
    const redact = document.getElementById("pii-redact").checked;
    const out = document.getElementById("pii-result");
    if (!text.trim()) return;
    out.classList.remove("hidden");
    out.textContent = "Scanning for secrets & PII…";
    try {
      const res = await apiJson("/api/v1/tools/pii-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: text, redact }),
      });
      const d = res.data;
      const items = (d.findings || [])
        .map((f) => `<li>${badge(f.severity)} <strong>${esc(f.title)}</strong> — <code>${esc(f.normalized_value)}</code></li>`)
        .join("");
      out.innerHTML = `
        <div class="row-between"><strong>Risk Score: ${esc(d.risk_score)}/100 (${esc(d.total_matches)} findings)</strong> ${badge(d.severity)}</div>
        <ul style="margin:8px 0 0;padding-left:18px;">${items || "<li>No leaked secrets or regulated PII detected.</li>"}</ul>
      `;
    } catch (err) {
      out.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  document.getElementById("form-file-meta").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("meta-file-input");
    const out = document.getElementById("file-meta-result");
    if (!input.files[0]) return;
    out.classList.remove("hidden");
    out.textContent = "Extracting cryptographic hashes, EXIF/PDF/OOXML metadata, and embedded leaks…";
    const fd = new FormData();
    fd.append("file", input.files[0]);
    try {
      const res = await apiJson("/api/v1/tools/file-metadata?redact=true", { method: "POST", body: fd });
      const d = res.data;
      out.innerHTML = `
        <strong>${esc(d.filename)}</strong> (${esc(d.mime_type)}, ${d.size_bytes.toLocaleString()} bytes)
        <p class="small">SHA-256: <code>${esc(d.hashes.sha256)}</code></p>
        <p class="small"><strong>Metadata Extracted:</strong></p>
        <pre class="code-box">${esc(JSON.stringify(d.metadata, null, 2))}</pre>
        <p class="small"><strong>Embedded Leak Score:</strong> ${esc(d.exposure.risk_score)}/100 (${esc(d.findings.length)} finding(s))</p>
      `;
    } catch (err) {
      out.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  // --- Watchlists, Hybrid RAG Search & AI Feedback ---
  async function refreshWatchlists() {
    const container = document.getElementById("watchlist-list");
    if (!container) return;
    try {
      const res = await apiJson("/api/v1/watchlists");
      if (!res.data.length) {
        container.innerHTML = '<div class="small muted">No monitored assets yet. Add a domain, brand, email, or IP above.</div>';
        return;
      }
      container.innerHTML = res.data
        .map(
          (a) => `
        <div class="list-item">
          <div>
            <strong>${esc(a.label)}</strong> <span class="badge badge-info">${esc(a.asset_type)}</span>
            <div class="small muted"><code>${esc(a.value)}</code> · Last Risk: ${esc(a.last_risk_score)}/100</div>
          </div>
          <div class="btn-group">
            <button type="button" class="btn btn-secondary wl-run" data-id="${esc(a.id)}">Re-Scan</button>
            <button type="button" class="btn btn-ghost wl-del" data-id="${esc(a.id)}">Remove</button>
          </div>
        </div>`
        )
        .join("");

      container.querySelectorAll(".wl-run").forEach((b) =>
        b.addEventListener("click", async () => {
          const r = await apiJson(`/api/v1/watchlists/${encodeURIComponent(b.dataset.id)}/run`, { method: "POST" });
          await loadScanDetails(r.data.job.id);
          refreshWatchlists();
        })
      );
      container.querySelectorAll(".wl-del").forEach((b) =>
        b.addEventListener("click", async () => {
          await apiJson(`/api/v1/watchlists/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" });
          refreshWatchlists();
        })
      );
    } catch (_) {}
  }

  document.getElementById("form-watchlist").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiJson("/api/v1/watchlists", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          asset_type: document.getElementById("wl-type").value,
          value: document.getElementById("wl-value").value.trim(),
          label: document.getElementById("wl-label").value.trim(),
        }),
      });
      document.getElementById("wl-value").value = "";
      refreshWatchlists();
    } catch (err) {
      alert(err.message);
    }
  });

  document.getElementById("form-rag-search").addEventListener("submit", async (e) => {
    e.preventDefault();
    const q = document.getElementById("rag-query").value.trim();
    const box = document.getElementById("rag-results");
    try {
      const res = await apiJson("/api/v1/tools/rag-search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: q, top_k: 4 }),
      });
      box.innerHTML = res.data.results
        .map(
          (c) => `
        <div class="result-box" style="margin-top:4px;">
          <div class="row-between">
            <strong>${esc(c.title)}</strong>
            <span class="small muted">RRF: ${esc(c.rerank_score)} · BM25: #${esc(c.bm25_rank || "-")}</span>
          </div>
          <p class="small">${esc(c.content)}</p>
          <a class="small" href="${esc(c.source_url)}" target="_blank" rel="noopener noreferrer">${esc(c.source_url)} &nearr;</a>
        </div>`
        )
        .join("");
    } catch (err) {
      box.innerHTML = `${badge("high")} ${esc(err.message)}`;
    }
  });

  async function sendFeedback(rating) {
    if (!currentJobId) return;
    const note = document.getElementById("fb-note").value.trim();
    const status = document.getElementById("fb-status");
    try {
      await apiJson("/api/v1/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ job_id: currentJobId, rating, correction: note || null }),
      });
      status.textContent = "Saved to AI eval feedback ledger.";
      document.getElementById("fb-note").value = "";
    } catch (err) {
      status.textContent = err.message;
    }
  }
  document.getElementById("btn-fb-up").addEventListener("click", () => sendFeedback("up"));
  document.getElementById("btn-fb-down").addEventListener("click", () => sendFeedback("down"));

  async function refreshRecentScans() {
    const box = document.getElementById("recent-scans");
    if (!box) return;
    try {
      const res = await apiJson("/api/v1/scans?limit=10");
      if (!res.data.length) {
        box.innerHTML = '<div class="small muted">No scans executed yet. Run any individual, organization, or brand check above.</div>';
        return;
      }
      box.innerHTML = res.data
        .map(
          (j) => `
        <div class="list-item">
          <div>
            ${badge(j.severity)} <strong>${esc(j.scan_type)}</strong> — <code>${esc(j.target)}</code>
            <div class="small muted">ID: ${esc(j.id)} · Status: ${esc(j.status)} · Risk: ${esc(j.risk_score)}/100</div>
          </div>
          <button type="button" class="btn btn-ghost view-scan" data-id="${esc(j.id)}">Inspect</button>
        </div>`
        )
        .join("");
      box.querySelectorAll(".view-scan").forEach((b) =>
        b.addEventListener("click", () => loadScanDetails(b.dataset.id))
      );
    } catch (_) {}
  }

  // --- Threat Feeds Hub, CISA KEV, Webhook Tester & 28-Feed Matrix ---
  async function refreshFeedsMatrix() {
    const box = document.getElementById("feeds-matrix");
    if (!box) return;
    try {
      const res = await apiJson("/api/v1/feeds/status");
      const d = res.data;
      const renderGroup = (title, map) => {
        const badges = Object.entries(map)
          .map(
            ([k, active]) =>
              `<span class="badge ${active ? "badge-ok" : "badge-info"}" style="margin:2px;">${esc(k)}: ${active ? "ACTIVE" : "KEY OPTIONAL"}</span>`
          )
          .join(" ");
        return `<div class="result-box" style="margin-top:4px;"><strong>${esc(title)}</strong><div style="margin-top:8px;display:flex;flex-wrap:wrap;gap:4px;">${badges}</div></div>`;
      };
      box.innerHTML =
        `<p class="small muted"><strong>${esc(d.active_total)} / ${esc(d.total_integrations)}</strong> integrations active · AI Engine: <code>${esc(d.ai_llm_provider)}</code></p>` +
        renderGroup("Free Zero-Key Feeds (Active Out of the Box)", d.free_zero_key_feeds) +
        renderGroup("Optional Enterprise Keyed Integrations (.env)", d.enterprise_keyed_feeds);
    } catch (_) {}
  }

  const tfForm = document.getElementById("form-threat-feed");
  if (tfForm) {
    tfForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const ind = document.getElementById("tf-indicator").value.trim();
      const kind = document.getElementById("tf-kind").value || null;
      const out = document.getElementById("tf-result");
      if (!ind) return;
      out.classList.remove("hidden");
      out.textContent = "Querying multi-feed threat intelligence in parallel…";
      try {
        const tfHeaders = { "Content-Type": "application/json" };
        if (turnstileEnabled && tfTurnstileToken) tfHeaders["X-Turnstile-Token"] = tfTurnstileToken;
        const res = await apiJson("/api/v1/tools/threat-feeds", {
          method: "POST",
          headers: tfHeaders,
          body: JSON.stringify({ indicator: ind, kind, redact: true }),
        });
        const d = res.data;
        const rows = (d.findings || [])
          .map((f) => `<li>${badge(f.severity)} <strong>${esc(f.collector)}:</strong> ${esc(f.title)}</li>`)
          .join("");
        out.innerHTML = `
          <div class="row-between"><strong>${esc(d.indicator)} (${esc(d.indicator_type)})</strong> <span class="small muted">${esc(d.feeds_queried.length)} feeds queried</span></div>
          <ul style="margin:8px 0;padding-left:18px;">${rows || "<li>No malicious/infostealer/ransomware matches returned by queried feeds.</li>"}</ul>
          <details><summary class="small muted" style="cursor:pointer;">Raw Feed Responses</summary><pre class="code-box">${esc(JSON.stringify(d.feeds, null, 2))}</pre></details>
        `;
      } catch (err) {
        out.innerHTML = `${badge("high")} ${esc(err.message)}`;
      } finally {
        if (turnstileEnabled) resetTfTurnstile();
      }
    });
  }

  const tfSseBtn = document.getElementById("btn-tf-sse-scan");
  if (tfSseBtn) {
    tfSseBtn.addEventListener("click", async () => {
      const ind = document.getElementById("tf-indicator").value.trim();
      const kind = document.getElementById("tf-kind").value || null;
      if (!ind) return;
      try {
        await startScan("threat_intel", ind, { indicator_type: kind, redact: true });
      } catch (err) {
        alert(err.message);
      }
    });
  }

  const kevForm = document.getElementById("form-cisa-kev");
  if (kevForm) {
    kevForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const raw = document.getElementById("kev-cves").value;
      const cves = raw.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
      const out = document.getElementById("kev-result");
      if (!cves.length) return;
      out.classList.remove("hidden");
      out.textContent = "Checking CISA KEV catalog…";
      try {
        const res = await apiJson("/api/v1/tools/cisa-kev", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cves }),
        });
        const d = res.data;
        const items = (d.matches || [])
          .map((m) => `<li>${badge("critical")} <strong>${esc(m.cve_id)}</strong> — ${esc(m.vendor)} ${esc(m.product)} (${esc(m.name)}) · Ransomware: <code>${esc(m.ransomware_use)}</code> · Due: <code>${esc(m.due_date)}</code></li>`)
          .join("");
        out.innerHTML = `<strong>Status: ${esc(d.status)} (${esc(d.matched_count)} KEV match(es))</strong><ul style="margin:8px 0 0;padding-left:18px;">${items || "<li>None of the supplied CVEs appear in CISA KEV.</li>"}</ul>`;
      } catch (err) {
        out.innerHTML = `${badge("high")} ${esc(err.message)}`;
      } finally {
        if (turnstileEnabled) resetTfTurnstile();
      }
    });
  }

  const whForm = document.getElementById("form-webhook-test");
  if (whForm) {
    whForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const url = document.getElementById("wh-url").value.trim() || null;
      const out = document.getElementById("wh-result");
      out.classList.remove("hidden");
      out.textContent = "Dispatching SSRF-checked test alert…";
      try {
        const res = await apiJson("/api/v1/webhooks/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ webhook_url: url }),
        });
        out.innerHTML = `<pre class="code-box">${esc(JSON.stringify(res.data, null, 2))}</pre>`;
      } catch (err) {
        out.innerHTML = `${badge("high")} ${esc(err.message)}`;
      } finally {
        if (turnstileEnabled) resetTfTurnstile();
      }
    });
  }

  const btnRefreshFeeds = document.getElementById("btn-refresh-feeds");
  if (btnRefreshFeeds) btnRefreshFeeds.addEventListener("click", refreshFeedsMatrix);

  document.getElementById("btn-refresh-metrics").addEventListener("click", refreshTelemetry);
  document.getElementById("btn-reload-scans").addEventListener("click", refreshRecentScans);

  loadPublicConfig();
  refreshTelemetry();
  refreshWatchlists();
  refreshRecentScans();
  refreshFeedsMatrix();
})();
