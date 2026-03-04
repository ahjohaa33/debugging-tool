let REPORT = null;
let SEARCH = "";

const els = {
  fileInput: document.getElementById("fileInput"),
  btnDemo: document.getElementById("btnDemo"),
  empty: document.getElementById("empty"),
  view: document.getElementById("view"),
  nav: document.getElementById("nav"),
  search: document.getElementById("search"),
  target: document.getElementById("target"),
  submissionBadge: document.getElementById("submissionBadge"),
  securityBadge: document.getElementById("securityBadge"),
  sectionTitle: document.getElementById("sectionTitle"),
  section: document.getElementById("section")
};

function badge(text, kind="") {
  const div = document.createElement("div");
  div.className = `badge ${kind}`.trim();
  div.textContent = text;
  return div;
}

function kvRow(k, v) {
  const row = document.createElement("div");
  row.className = "kvRow";
  const kk = document.createElement("div"); kk.className = "k"; kk.textContent = k;
  const vv = document.createElement("div"); vv.className = "v"; vv.textContent = v ?? "";
  row.appendChild(kk); row.appendChild(vv);
  return row;
}

function setActive(section) {
  for (const btn of els.nav.querySelectorAll(".navItem")) {
    btn.classList.toggle("active", btn.dataset.section === section);
  }
}

function matchesSearch(str) {
  if (!SEARCH) return true;
  return String(str || "").toLowerCase().includes(SEARCH);
}

function renderTop() {
  els.target.innerHTML = "";
  els.submissionBadge.innerHTML = "";
  els.securityBadge.innerHTML = "";

  const t = REPORT.target || {};
  const nav = REPORT.navigation || {};
  els.target.appendChild(kvRow("Input URL", t.inputUrl));
  els.target.appendChild(kvRow("Final URL", t.finalUrl));
  els.target.appendChild(kvRow("Title", t.title));
  els.target.appendChild(kvRow("Scanned At", REPORT.scannedAt));
  els.target.appendChild(kvRow("Load Time", `${nav.durationMs ?? "?"} ms`));

  const s = REPORT.submission || {};
  if (s.likelyNativeHtmlSubmit) els.submissionBadge.appendChild(badge("Native HTML Submit", "good"));
  if (s.likelyJsPreventDefault) els.submissionBadge.appendChild(badge("JS preventDefault()", "warn"));
  if (s.likelyFetchXhrSubmit) els.submissionBadge.appendChild(badge("Fetch/XHR Submit", "warn"));
  if (s.likelyGraphql) els.submissionBadge.appendChild(badge("GraphQL-ish", "warn"));
  if (!s.likelyNativeHtmlSubmit && !s.likelyJsPreventDefault && !s.likelyFetchXhrSubmit) els.submissionBadge.appendChild(badge("Unknown/No submit observed", "bad"));

  const sec = REPORT.security || {};
  els.securityBadge.appendChild(badge(`CSRF signals: ${sec.csrfSignals ? "yes" : "no"}`, sec.csrfSignals ? "good" : "warn"));

  const cap = sec.captchaSignals || {};
  const captchaYes = cap.hasRecaptcha || cap.hasHCaptcha || cap.hasTurnstile || cap.keyword;
  els.securityBadge.appendChild(badge(`CAPTCHA signals: ${captchaYes ? "yes" : "no"}`, captchaYes ? "warn" : "good"));

  if (sec.rateLimitSignals) els.securityBadge.appendChild(badge("Rate limit/403 seen", "warn"));
  if (sec.replayResistanceLikely) els.securityBadge.appendChild(badge("Replay resistance likely", "good"));
}

function renderSummary() {
  const wrap = document.createElement("div");

  const forms = REPORT.dom?.forms?.length ?? 0;
  const endpoints = REPORT.submission?.observedEndpoints?.length ?? 0;
  const changed = REPORT.provenance?.summary?.changedFields ?? 0;
  const tokenCount = REPORT.tokens?.length ?? 0;
  const frameworks = REPORT.frameworkHints?.join(", ") || "None detected";

  wrap.innerHTML = `
    <div class="small">High-level overview (filter affects tables, not this summary).</div>
    <table class="table">
      <tr><th>Metric</th><th>Value</th></tr>
      <tr><td>Forms detected</td><td>${forms}</td></tr>
      <tr><td>Endpoints observed</td><td>${endpoints}</td></tr>
      <tr><td>Changed fields (provenance)</td><td>${changed}</td></tr>
      <tr><td>Token-ish fields found</td><td>${tokenCount}</td></tr>
      <tr><td>Framework hints</td><td>${frameworks}</td></tr>
    </table>
  `;
  return wrap;
}

function renderForms() {
  const forms = REPORT.dom?.forms || [];
  const wrap = document.createElement("div");

  const table = document.createElement("table");
  table.className = "table";
  table.innerHTML = `<tr>
    <th>Form</th><th>Method</th><th>Action</th><th>Enctype</th><th>Inputs (names)</th>
  </tr>`;

  for (const f of forms) {
    const name = f.id || f.name || "(unnamed)";
    const action = f.action ? f.action : "(current URL)";
    const inputs = (f.inputs || []).map(i => i.name || i.id).filter(Boolean).slice(0, 30).join(", ");
    const rowText = `${name} ${f.method} ${action} ${inputs}`;

    if (!matchesSearch(rowText)) continue;

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${escapeHtml(name)}</td>
      <td>${escapeHtml(f.method)}</td>
      <td>${escapeHtml(action)}</td>
      <td>${escapeHtml(f.enctype || "")}</td>
      <td>${escapeHtml(inputs || "")}<div class="small">${(f.inputs||[]).filter(i=>i.hidden).length} hidden</div></td>
    `;
    table.appendChild(tr);
  }

  wrap.appendChild(table);
  return wrap;
}

function renderSubmission() {
  const s = REPORT.submission || {};
  const wrap = document.createElement("div");
  const eps = (s.observedEndpoints || []).filter(e => matchesSearch(e));

  const list = eps.map(e => `<li><code>${escapeHtml(e)}</code></li>`).join("");
  wrap.innerHTML = `
    <div class="small">Classification is heuristic. Endpoints come from real observed network traffic.</div>
    <div style="margin-top:10px" class="badges">
      ${s.likelyNativeHtmlSubmit ? `<span class="badge good">Native HTML Submit</span>` : ``}
      ${s.likelyJsPreventDefault ? `<span class="badge warn">JS preventDefault</span>` : ``}
      ${s.likelyFetchXhrSubmit ? `<span class="badge warn">Fetch/XHR</span>` : ``}
      ${s.likelyGraphql ? `<span class="badge warn">GraphQL-ish</span>` : ``}
    </div>

    <h3 style="margin:14px 0 8px">Payload types (count)</h3>
    <pre>${escapeHtml(JSON.stringify(s.payloadTypes || {}, null, 2))}</pre>

    <h3 style="margin:14px 0 8px">Observed endpoints</h3>
    <ul>${list || "<li class='small'>No endpoints matched the current search filter.</li>"}</ul>

    <h3 style="margin:14px 0 8px">Multi-step indicators</h3>
    <pre>${escapeHtml(JSON.stringify(s.multiStepIndicators || [], null, 2))}</pre>
  `;
  return wrap;
}

function renderProvenance() {
  const p = REPORT.provenance || {};
  const fields = (p.fields || []).filter(f => matchesSearch(`${f.field} ${f.form} ${f.provenance}`));

  const wrap = document.createElement("div");
  wrap.innerHTML = `
    <div class="small">Tracks value changes across page lifecycle: after load, after interaction (probe mode).</div>
    <pre>${escapeHtml(JSON.stringify(p.summary || {}, null, 2))}</pre>
  `;

  const table = document.createElement("table");
  table.className = "table";
  table.innerHTML = `<tr><th>Field</th><th>Form</th><th>Provenance</th><th>Changes</th></tr>`;

  for (const f of fields.slice(0, 200)) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${escapeHtml(f.field)}</td>
      <td>${escapeHtml(f.form)}</td>
      <td>${escapeHtml(f.provenance)}</td>
      <td><pre>${escapeHtml(JSON.stringify(f.changes, null, 2))}</pre></td>
    `;
    table.appendChild(tr);
  }

  wrap.appendChild(table);
  return wrap;
}

function renderTokens() {
  const t = (REPORT.tokens || []).filter(x => matchesSearch(`${x.name} ${x.location} ${x.suspectedTypes.join(" ")}`));
  const corr = REPORT.tokenCorrelation || {};
  const wrap = document.createElement("div");

  wrap.innerHTML = `
    <div class="small">Defensive token analysis. Raw token values are not stored.</div>
    <h3 style="margin:14px 0 8px">Token correlations</h3>
    <pre>${escapeHtml(JSON.stringify(corr.correlations || [], null, 2))}</pre>
    <h3 style="margin:14px 0 8px">Token-ish fields detected</h3>
  `;

  const table = document.createElement("table");
  table.className = "table";
  table.innerHTML = `<tr><th>Name</th><th>Suspected types</th><th>Location</th><th>Source</th><th>Shape</th></tr>`;

  for (const x of t.slice(0, 250)) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${escapeHtml(x.name)}</td>
      <td>${escapeHtml((x.suspectedTypes || []).join(", "))}</td>
      <td>${escapeHtml(x.location)}</td>
      <td>${escapeHtml(x.source)}</td>
      <td>${escapeHtml(x.shape || "")}</td>
    `;
    table.appendChild(tr);
  }
  wrap.appendChild(table);

  // Request-side candidates
  const reqCandidates = (corr.tokenishRequests || []).filter(r => matchesSearch(r.req));
  wrap.innerHTML += `<h3 style="margin:14px 0 8px">Requests containing token-ish names</h3>`;
  wrap.innerHTML += `<pre>${escapeHtml(JSON.stringify(reqCandidates.slice(0, 30), null, 2))}</pre>`;

  return wrap;
}

function renderNetwork() {
  const net = REPORT.network || [];
  const rows = net.filter(n => matchesSearch(`${n.request.method} ${n.request.url} ${n.classification.contentType}`));

  const wrap = document.createElement("div");
  const table = document.createElement("table");
  table.className = "table";
  table.innerHTML = `<tr><th>Method</th><th>URL</th><th>Status</th><th>Content-Type</th><th>GraphQL</th></tr>`;

  for (const n of rows.slice(0, 200)) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><code>${escapeHtml(n.request.method)}</code></td>
      <td>${escapeHtml(n.request.url)}</td>
      <td>${escapeHtml(String(n.response.status))}</td>
      <td>${escapeHtml(n.classification.contentType || "")}</td>
      <td>${n.classification.isGraphQL ? "✅" : "—"}</td>
    `;
    table.appendChild(tr);
  }
  wrap.appendChild(table);

  wrap.innerHTML += `<h3 style="margin:14px 0 8px">Selected payload preview (first few)</h3>`;
  const previews = rows
    .filter(n => n.request.postData && n.request.postData !== "[FormData]")
    .slice(0, 5)
    .map(n => ({
      endpoint: `${n.request.method} ${n.request.url}`,
      contentType: n.classification.contentType,
      postDataPreview: n.request.postData
    }));
  wrap.innerHTML += `<pre>${escapeHtml(JSON.stringify(previews, null, 2))}</pre>`;
  return wrap;
}

function renderTimeline() {
  const tl = REPORT.timeline || [];
  const rows = tl.filter(x => matchesSearch(`${x.kind} ${x.url} ${x.method || ""}`));

  const wrap = document.createElement("div");
  wrap.innerHTML = `<div class="small">Sequence of requests/responses captured during scan.</div>`;

  const table = document.createElement("table");
  table.className = "table";
  table.innerHTML = `<tr><th>Time</th><th>Kind</th><th>Method/Status</th><th>URL</th></tr>`;

  for (const e of rows.slice(0, 250)) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${escapeHtml(new Date(e.t).toLocaleTimeString())}</td>
      <td>${escapeHtml(e.kind)}</td>
      <td>${escapeHtml(String(e.method || e.status || ""))}</td>
      <td>${escapeHtml(e.url)}</td>
    `;
    table.appendChild(tr);
  }

  wrap.appendChild(table);
  return wrap;
}

function renderProbe() {
  const p = REPORT.probe || { enabled:false };
  const wrap = document.createElement("div");
  wrap.innerHTML = `
    <div class="small">Probe clicks submit-like controls. Run with <code>--probe</code> to enable.</div>
    <pre>${escapeHtml(JSON.stringify({enabled:p.enabled, targets:p.targets, attempted:p.attempted, notes:p.notes}, null, 2))}</pre>
  `;
  return wrap;
}

function renderSecurity() {
  const sec = REPORT.security || {};
  const wrap = document.createElement("div");
  wrap.innerHTML = `
    <div class="small">Defensive posture labels (not exploitation).</div>
    <pre>${escapeHtml(JSON.stringify(sec, null, 2))}</pre>
  `;
  return wrap;
}

function renderRaw() {
  const wrap = document.createElement("div");
  wrap.innerHTML = `<pre>${escapeHtml(JSON.stringify(REPORT, null, 2))}</pre>`;
  return wrap;
}

function escapeHtml(s) {
  return String(s ?? "")
    .replaceAll("&","&amp;")
    .replaceAll("<","&lt;")
    .replaceAll(">","&gt;")
    .replaceAll('"',"&quot;")
    .replaceAll("'","&#039;");
}

function renderSection(section) {
  els.section.innerHTML = "";
  els.sectionTitle.textContent = sectionLabel(section);

  const map = {
    summary: renderSummary,
    forms: renderForms,
    submission: renderSubmission,
    provenance: renderProvenance,
    tokens: renderTokens,
    network: renderNetwork,
    timeline: renderTimeline,
    probe: renderProbe,
    security: renderSecurity,
    raw: renderRaw
  };

  const node = (map[section] ? map[section]() : renderSummary());
  els.section.appendChild(node);
}

function sectionLabel(key) {
  return ({
    summary:"Summary",
    forms:"Forms",
    submission:"Submission",
    provenance:"Provenance",
    tokens:"Tokens",
    network:"Network",
    timeline:"Timeline",
    probe:"Probe",
    security:"Security",
    raw:"Raw JSON"
  })[key] || "Summary";
}

function showReport() {
  els.empty.classList.add("hidden");
  els.view.classList.remove("hidden");
  renderTop();
  renderSection("summary");
  setActive("summary");
}

els.fileInput.addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const txt = await file.text();
  try {
    REPORT = JSON.parse(txt);
    SEARCH = "";
    els.search.value = "";
    showReport();
  } catch {
    alert("Invalid JSON file.");
  }
});

els.nav.addEventListener("click", (e) => {
  const btn = e.target.closest(".navItem");
  if (!btn || !REPORT) return;
  const section = btn.dataset.section;
  setActive(section);
  renderSection(section);
});

els.search.addEventListener("input", () => {
  SEARCH = els.search.value.trim().toLowerCase();
  const active = els.nav.querySelector(".navItem.active")?.dataset.section || "summary";
  if (REPORT) renderSection(active);
});

els.btnDemo.addEventListener("click", () => {
  REPORT = {
    scannedAt: new Date().toISOString(),
    target: { inputUrl: "demo", finalUrl: "demo", title: "Demo" },
    navigation: { durationMs: 0 },
    dom: { forms: [] },
    submission: { observedEndpoints: [], payloadTypes: {} },
    provenance: { summary: { changedFields: 0 }, fields: [] },
    tokens: [],
    tokenCorrelation: { correlations: [], tokenishRequests: [] },
    security: { csrfSignals: false, captchaSignals: {}, rateLimitSignals: false, replayResistanceLikely: false },
    network: [],
    timeline: [],
    probe: { enabled: false }
  };
  showReport();
});