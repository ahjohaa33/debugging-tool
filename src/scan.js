import { chromium } from "playwright";
import { buildInitScript } from "./hooks.js";
import {
  sha256Short,
  safeJsonParse,
  normalizeUrl,
  classifyContentType,
  looksLikeGraphQL,
  tokenNameHeuristic,
  valueShape
} from "./util.js";

async function captureFormState(page, label) {
  return await page.evaluate((label) => {
    const stamp = Date.now();
    const forms = Array.from(document.forms).map((f) => {
      const inputs = Array.from(f.querySelectorAll("input, select, textarea")).map((el) => {
        const tag = el.tagName.toLowerCase();
        const type = (el.getAttribute("type") || "").toLowerCase() || null;
        const name = el.getAttribute("name") || null;
        const id = el.id || null;

        let value = el.value ?? null;
        if (tag === "input" && (type === "password" || type === "file")) value = "[redacted]";

        return {
          tag, type, name, id,
          hidden: (tag === "input" && type === "hidden") || el.hasAttribute("hidden"),
          disabled: el.disabled || false,
          value
        };
      });

      return {
        id: f.id || null,
        name: f.getAttribute("name") || null,
        method: (f.getAttribute("method") || "GET").toUpperCase(),
        action: f.getAttribute("action") || null,
        enctype: f.getAttribute("enctype") || null,
        inputs
      };
    });

    return { label, stamp, forms, url: location.href, title: document.title };
  }, label);
}

function buildProvenance(stateA, stateB, stateC) {
  // Compare values by (formIndex + input name/id)
  const index = (state) => {
    const map = new Map();
    state.forms.forEach((f, fi) => {
      (f.inputs || []).forEach((i, ii) => {
        const key = `${fi}:${i.name || ""}:${i.id || ""}:${i.tag}:${i.type || ""}:${ii}`;
        map.set(key, { form: f, input: i });
      });
    });
    return map;
  };

  const A = index(stateA);
  const B = index(stateB);
  const C = stateC ? index(stateC) : null;

  const findings = [];
  for (const [k, a] of A.entries()) {
    const b = B.get(k);
    const c = C?.get(k);
    if (!b) continue;

    const av = a.input.value;
    const bv = b.input.value;
    const cv = c?.input?.value;

    const changedAB = av !== bv;
    const changedBC = stateC ? (bv !== cv) : false;

    if (changedAB || changedBC) {
      findings.push({
        field: a.input.name || a.input.id || "(unnamed)",
        form: a.form.id || a.form.name || "(unnamed form)",
        hidden: !!a.input.hidden,
        disabled: !!a.input.disabled,
        changes: [
          changedAB ? { from: av, to: bv, phase: "after-load" } : null,
          changedBC ? { from: bv, to: cv, phase: "after-interaction" } : null
        ].filter(Boolean)
      });
    }
  }

  // Summaries: classify
  const classified = findings.map((f) => {
    const phases = f.changes.map(c => c.phase);
    let provenance = "dynamic";
    if (phases.includes("after-load") && !phases.includes("after-interaction")) provenance = "server-provided or hydration";
    if (!phases.includes("after-load") && phases.includes("after-interaction")) provenance = "client-generated on interaction";
    if (f.hidden) provenance += " (hidden)";
    return { ...f, provenance };
  });

  return {
    summary: {
      changedFields: classified.length,
      hiddenChanged: classified.filter(x => x.hidden).length
    },
    fields: classified.slice(0, 200)
  };
}

function extractTokenCandidatesFromRequest(entry) {
  // Defensive: we only hash + label patterns, we don't store full secrets.
  const headers = entry.request.headers || {};
  const body = entry.request.postData || "";
  const url = entry.request.url || "";
  const candidates = [];

  for (const [k, v] of Object.entries(headers)) {
    if (/csrf|xsrf|token|nonce|authorization|idempotency|state/i.test(k)) {
      candidates.push({ where: "header", name: k, hash: sha256Short(v), shape: valueShape(v) });
    }
  }

  // body candidates
  if (body && body !== "[FormData]") {
    // Try JSON
    const j = safeJsonParse(body);
    if (j && typeof j === "object") {
      const stack = [{ obj: j, path: "$" }];
      while (stack.length) {
        const { obj, path } = stack.pop();
        for (const [k, v] of Object.entries(obj)) {
          const p = `${path}.${k}`;
          if (typeof v === "string" && /csrf|xsrf|token|nonce|state|idempotency/i.test(k)) {
            candidates.push({ where: "json", name: p, hash: sha256Short(v), shape: valueShape(v) });
          } else if (v && typeof v === "object") {
            stack.push({ obj: v, path: p });
          }
        }
      }
    } else {
      // urlencoded style: a=b&c=d
      const pairs = body.split("&").slice(0, 200);
      for (const p of pairs) {
        const [kRaw, vRaw] = p.split("=");
        const k = decodeURIComponent(kRaw || "");
        const v = decodeURIComponent(vRaw || "");
        if (/csrf|xsrf|token|nonce|state|idempotency/i.test(k)) {
          candidates.push({ where: "body", name: k, hash: sha256Short(v), shape: valueShape(v) });
        }
      }
    }
  }
  return candidates;
}

function correlateTokens(domTokensTiny, metaTokensTiny, networkEntries) {
  // dom/meta tokens in hooks use tinyHash, but we also have DOM in scan for full values redacted?
  // We'll do best-effort matching via request side sha256Short and also store tiny hashes for runtime correlation.
  // Approach:
  // - produce two correlation sets:
  //   (1) by name similarity (csrf-ish) + source + “sent via header/body”
  //   (2) by body/header pattern presence
  // True value matching is intentionally limited.

  const correlations = [];

  const tokenishRequests = [];
  for (const n of networkEntries) {
    const cands = extractTokenCandidatesFromRequest(n);
    if (cands.length) tokenishRequests.push({ req: `${n.request.method} ${n.request.url}`, cands });
  }

  // Name-based correlation summary
  const observedNames = new Set();
  for (const t of tokenishRequests) for (const c of t.cands) observedNames.add(c.name.toLowerCase());

  const domSummary = (domTokensTiny || []).map(t => ({
    source: t.source,
    name: t.name,
    suspectedTypes: tokenNameHeuristic(t.name),
    runtimeTinyHash: t.hash
  }));

  const metaSummary = (metaTokensTiny || []).map(t => ({
    source: t.source,
    name: t.name,
    suspectedTypes: tokenNameHeuristic(t.name),
    runtimeTinyHash: t.hash
  }));

  // Correlation verdicts by suspected type
  const types = ["csrf", "nonce", "state", "idempotency", "auth"];
  for (const type of types) {
    const inDom = domSummary.some(x => x.suspectedTypes.includes(type));
    const inMeta = metaSummary.some(x => x.suspectedTypes.includes(type));
    const inReq = [...observedNames].some(n => new RegExp(type === "auth" ? "authorization|bearer|token" : type, "i").test(n));
    if (inDom || inMeta || inReq) {
      correlations.push({
        type,
        foundIn: {
          dom: inDom,
          meta: inMeta,
          request: inReq
        },
        note: "Correlation is heuristic (defensive). Raw token values are not stored."
      });
    }
  }

  return { correlations, tokenishRequests: tokenishRequests.slice(0, 50) };
}

async function findClickableSubmitTargets(page) {
  return await page.evaluate(() => {
    const visible = (el) => {
      const r = el.getBoundingClientRect();
      const style = window.getComputedStyle(el);
      return r.width > 0 && r.height > 0 && style.visibility !== "hidden" && style.display !== "none";
    };

    // Prefer buttons likely to submit
    const candidates = [
      ...document.querySelectorAll("button[type='submit'], input[type='submit'], button:not([type])")
    ].filter(visible);

    return candidates.slice(0, 3).map((el, idx) => {
      const tag = el.tagName.toLowerCase();
      const text = (el.innerText || el.value || "").trim().slice(0, 80);
      const id = el.id || null;
      const cls = el.className || null;

      // Best effort selector
      let selector = null;
      if (id) selector = `#${CSS.escape(id)}`;
      else if (tag === "input" && el.getAttribute("type") === "submit" && el.getAttribute("value")) {
        selector = `input[type="submit"][value="${el.getAttribute("value").replace(/"/g, '\\"')}"]`;
      } else {
        selector = `${tag}:nth-of-type(${idx + 1})`;
      }

      return { tag, text, id, className: cls, selector };
    });
  });
}

export async function runScan({
  url,
  headful = false,
  extraWaitMs = 2500,
  probeSubmit = false,
  probeDelayMs = 1500
}) {
  const browser = await chromium.launch({ headless: !headful });
  const context = await browser.newContext();
  const page = await context.newPage();

  await page.addInitScript(buildInitScript());

  const network = [];
  const timeline = [];

  page.on("request", (req) => {
    timeline.push({ t: Date.now(), kind: "request", url: req.url(), method: req.method(), type: req.resourceType() });
  });

  page.on("response", async (res) => {
    const req = res.request();
    const headers = req.headers();
    const postData = (req.postData() || "").slice(0, 4000);

    const entry = {
      time: Date.now(),
      request: {
        url: req.url(),
        method: req.method(),
        headers,
        postData,
        resourceType: req.resourceType()
      },
      response: {
        status: res.status(),
        headers: res.headers()
      },
      classification: {
        contentType: classifyContentType(headers),
        isGraphQL: looksLikeGraphQL(req.url(), headers, postData)
      }
    };
    network.push(entry);
    timeline.push({ t: Date.now(), kind: "response", url: req.url(), status: res.status() });
  });

  const navStart = Date.now();
  await page.goto(url, { waitUntil: "domcontentloaded" });
  await page.waitForLoadState("networkidle").catch(() => {});
  if (extraWaitMs) await page.waitForTimeout(extraWaitMs);
  const navEnd = Date.now();

  const state0 = await captureFormState(page, "t0_domcontentloaded-ish");
  // a second state after idle
  await page.waitForTimeout(500);
  const state1 = await captureFormState(page, "t1_after_load");

  const hooksBeforeProbe = await page.evaluate(() => window.__FORM_FORENSICS__?.get?.() || null);

  // Submit probe (optional)
  let probe = { enabled: probeSubmit, targets: [], attempted: [], notes: [] };
  let state2 = null;

  if (probeSubmit) {
    // Safety note
    probe.notes.push("Probe clicks submit-like buttons without entering credentials. This may trigger validation errors or harmless requests. Use on pages you have permission to test.");

    const targets = await findClickableSubmitTargets(page);
    probe.targets = targets;

    for (const t of targets) {
      try {
        probe.attempted.push({ ...t, status: "attempting" });
        // Try click
        await page.locator(t.selector).first().click({ timeout: 5000 }).catch(async () => {
          // fallback: click by text if possible
          if (t.text) await page.getByText(t.text, { exact: false }).first().click({ timeout: 3000 });
        });
        await page.waitForTimeout(probeDelayMs);
        probe.attempted[probe.attempted.length - 1].status = "clicked";
      } catch (e) {
        probe.attempted[probe.attempted.length - 1].status = "failed";
        probe.attempted[probe.attempted.length - 1].error = String(e?.message || e);
      }
    }

    state2 = await captureFormState(page, "t2_after_interaction");
  }

  const finalUrl = page.url();
  const hooksAfterProbe = await page.evaluate(() => window.__FORM_FORENSICS__?.get?.() || null);

  // DOM + meta
  const dom = await page.evaluate(() => {
    const forms = Array.from(document.forms).map((f) => {
      const inputs = Array.from(f.querySelectorAll("input, select, textarea")).map((el) => ({
        tag: el.tagName.toLowerCase(),
        type: (el.getAttribute("type") || "").toLowerCase() || null,
        name: el.getAttribute("name") || null,
        id: el.id || null,
        value: (el instanceof HTMLInputElement && (el.type === "password" || el.type === "file")) ? "[redacted]" : (el.value ?? null),
        hidden: (el instanceof HTMLInputElement && el.type === "hidden") || el.hasAttribute("hidden"),
        disabled: el.disabled || false
      }));

      return {
        id: f.id || null,
        name: f.getAttribute("name") || null,
        method: (f.getAttribute("method") || "GET").toUpperCase(),
        action: f.getAttribute("action") || null,
        enctype: f.getAttribute("enctype") || null,
        autocomplete: f.getAttribute("autocomplete") || null,
        inputs
      };
    });

    const metas = Array.from(document.querySelectorAll("meta")).map(m => ({
      name: m.getAttribute("name"),
      property: m.getAttribute("property"),
      content: m.getAttribute("content")
    }));

    return { forms, metas, title: document.title };
  });

  const frameworkHints = await page.evaluate(() => {
    const hints = [];
    if (document.querySelector("[data-reactroot], [data-reactid]")) hints.push("React-ish DOM markers");
    if (document.querySelector("[data-v-app], [data-vue]")) hints.push("Vue-ish DOM markers");
    if (document.querySelector("[ng-version], [ng-app]")) hints.push("Angular-ish DOM markers");
    if (window.__NEXT_DATA__) hints.push("Next.js (__NEXT_DATA__)");
    if (window.__NUXT__) hints.push("Nuxt (__NUXT__)");
    return hints;
  });

  // Token & protection analysis (defensive)
  const tokenFindings = [];
  for (const form of dom.forms) {
    for (const inp of form.inputs) {
      if (!inp.name) continue;
      const types = tokenNameHeuristic(inp.name);
      if (types.length) {
        tokenFindings.push({
          location: `form:${form.id || form.name || "(unnamed)"}`,
          name: inp.name,
          suspectedTypes: types,
          source: "DOM input",
          shape: typeof inp.value === "string" ? valueShape(inp.value) : "unknown"
        });
      }
    }
  }
  for (const m of dom.metas) {
    const key = m.name || m.property || "";
    const types = tokenNameHeuristic(key);
    if (types.length) {
      tokenFindings.push({
        location: "meta",
        name: key,
        suspectedTypes: types,
        source: "meta tag",
        shape: valueShape(m.content || "")
      });
    }
  }

  // Submission classification
  const submission = classifySubmission(dom, hooksAfterProbe, network, finalUrl, url);

  // Provenance
  const provenance = buildProvenance(state0, state1, state2);

  // Correlate tokens with requests (heuristics + hashed)
  const correlation = correlateTokens(
    hooksAfterProbe?.domTokenHashes,
    hooksAfterProbe?.metaTokenHashes,
    network
  );

  // Security posture (labels only)
  const security = {
    csrfSignals: tokenFindings.some(t => t.suspectedTypes.includes("csrf")) || correlation.correlations.some(c => c.type === "csrf" && c.foundIn.request),
    captchaSignals: await page.evaluate(() => {
      const text = document.body?.innerText || "";
      const hasRecaptcha = !!document.querySelector(".g-recaptcha, iframe[src*='recaptcha']");
      const hasHCaptcha = !!document.querySelector("iframe[src*='hcaptcha'], .h-captcha");
      const hasTurnstile = !!document.querySelector("iframe[src*='turnstile'], .cf-turnstile");
      const keyword = /captcha/i.test(text);
      return { hasRecaptcha, hasHCaptcha, hasTurnstile, keyword };
    }),
    rateLimitSignals: network.some(n => [429, 403].includes(n.response.status)),
    replayResistanceLikely: correlation.correlations.some(c => c.type === "idempotency" && c.foundIn.request)
  };

  await browser.close();

  return {
    scannedAt: new Date().toISOString(),
    target: { inputUrl: url, finalUrl, title: dom.title },
    navigation: { startedAt: navStart, endedAt: navEnd, durationMs: navEnd - navStart },
    dom,
    frameworkHints,
    hooks: {
      beforeProbe: hooksBeforeProbe,
      afterProbe: hooksAfterProbe
    },
    submission,
    provenance,
    tokens: tokenFindings,
    tokenCorrelation: correlation,
    security,
    network: network.slice(0, 250),
    timeline: timeline.slice(0, 500),
    probe
  };
}

function classifySubmission(dom, hooks, network, finalUrl, inputUrl) {
  const result = {
    hasForms: dom.forms.length > 0,
    likelyNativeHtmlSubmit: false,
    likelyJsPreventDefault: false,
    likelyFetchXhrSubmit: false,
    likelyGraphql: false,
    multiStepIndicators: [],
    observedEndpoints: [],
    payloadTypes: {}
  };

  const endpoints = new Set();
  for (const n of network) {
    const m = n.request.method;
    const u = n.request.url;
    if (["POST", "PUT", "PATCH", "DELETE"].includes(m)) endpoints.add(`${m} ${u}`);
    if (n.classification.isGraphQL) endpoints.add(`${m} ${u} (GraphQL-ish)`);
    const pt = n.classification.contentType || "unknown";
    result.payloadTypes[pt] = (result.payloadTypes[pt] || 0) + 1;
  }
  result.observedEndpoints = Array.from(endpoints).slice(0, 40);

  const preventCount = hooks?.preventDefaults?.length || 0;
  const fetchCount = hooks?.fetchCalls?.length || 0;
  const xhrCount = hooks?.xhrCalls?.length || 0;
  const gqlCount = network.filter(n => n.classification.isGraphQL).length;

  result.likelyJsPreventDefault = preventCount > 0;
  result.likelyFetchXhrSubmit = (fetchCount + xhrCount) > 0;
  result.likelyGraphql = gqlCount > 0;

  const hasFormPosts = network.some(n =>
    n.request.method === "POST" &&
    (n.classification.contentType === "application/x-www-form-urlencoded" || n.classification.contentType === "multipart/form-data")
  );
  result.likelyNativeHtmlSubmit = dom.forms.length > 0 && hasFormPosts && !result.likelyJsPreventDefault;

  // Multi-step signals
  const wizardWords = ["step", "wizard", "next", "continue", "progress"];
  for (const f of dom.forms) {
    const names = (f.inputs || []).map(i => (i.name || "").toLowerCase()).join(" ");
    if (wizardWords.some(w => names.includes(w))) result.multiStepIndicators.push(`Form ${f.id || f.name || "(unnamed)"} has wizard-ish fields`);
  }
  if (finalUrl && inputUrl && finalUrl !== inputUrl) {
    result.multiStepIndicators.push("Navigation ended on a different URL (redirect/route change possible)");
  }
  return result;
}