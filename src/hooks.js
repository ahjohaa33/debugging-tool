export function buildInitScript() {
  return `
(() => {
  const LOG = {
    listeners: [],
    preventDefaults: [],
    fetchCalls: [],
    xhrCalls: [],
    notes: [],
    domTokenHashes: [],    // [{name, hash, source}]
    metaTokenHashes: [],   // [{name, hash}]
  };

  // Tiny hash (not cryptographic, but ok for matching client-side)
  // We'll also do server-side sha256Short later for consistency.
  function tinyHash(str) {
    str = String(str || "");
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return ("00000000" + (h >>> 0).toString(16)).slice(-8);
  }

  const origAdd = EventTarget.prototype.addEventListener;
  const origPrevent = Event.prototype.preventDefault;
  const origFetch = window.fetch;
  const OrigXHR = window.XMLHttpRequest;

  function safeToString(fn) {
    try { return Function.prototype.toString.call(fn).slice(0, 2000); } catch { return "[unavailable]"; }
  }

  // Capture meta + DOM token-ish values early
  function captureTokenish() {
    try {
      // meta tokens
      const metas = Array.from(document.querySelectorAll("meta[name], meta[property]"));
      for (const m of metas) {
        const key = m.getAttribute("name") || m.getAttribute("property") || "";
        const val = m.getAttribute("content") || "";
        if (/csrf|xsrf|nonce|state|token/i.test(key)) {
          LOG.metaTokenHashes.push({ name: key, hash: tinyHash(val), source: "meta" });
        }
      }

      // hidden inputs token-ish
      const inputs = Array.from(document.querySelectorAll("input[type='hidden'][name]"));
      for (const el of inputs) {
        const name = el.getAttribute("name") || "";
        const val = el.value || "";
        if (/csrf|xsrf|nonce|state|token|verification/i.test(name)) {
          LOG.domTokenHashes.push({ name, hash: tinyHash(val), source: "hidden-input" });
        }
      }
    } catch {}
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", captureTokenish, { once: true });
  } else captureTokenish();

  EventTarget.prototype.addEventListener = function(type, listener, options) {
    try {
      if (type === "submit" || type === "click") {
        LOG.listeners.push({
          type,
          target: (this && this.tagName) ? this.tagName : (this === window ? "window" : "unknown"),
          id: this?.id || null,
          className: this?.className || null,
          listenerSnippet: typeof listener === "function" ? safeToString(listener) : "[non-function]"
        });
      }
    } catch {}
    return origAdd.call(this, type, listener, options);
  };

  Event.prototype.preventDefault = function() {
    try {
      LOG.preventDefaults.push({
        eventType: this?.type || "unknown",
        target: this?.target?.tagName || null,
        targetId: this?.target?.id || null,
        time: Date.now()
      });
    } catch {}
    return origPrevent.call(this);
  };

  window.fetch = async function(input, init = {}) {
    try {
      const url = (typeof input === "string") ? input : (input?.url || "[unknown]");
      const method = (init?.method || "GET").toUpperCase();
      const headers = init?.headers || null;

      const headerObj = headers
        ? (typeof headers.entries === "function" ? Object.fromEntries(headers.entries()) : headers)
        : null;

      const bodyType =
        init?.body instanceof FormData ? "FormData" :
        typeof init?.body === "string" ? "string" :
        init?.body ? (typeof init.body) : null;

      let bodyPreview = null;
      let bodyHash = null;
      if (typeof init?.body === "string") {
        bodyPreview = init.body.slice(0, 2000);
        bodyHash = tinyHash(init.body);
      } else if (init?.body instanceof FormData) {
        bodyHash = "[FormData]";
      }

      // token-ish header hashes only (no raw)
      const tokenishHeaders = {};
      if (headerObj) {
        for (const [k, v] of Object.entries(headerObj)) {
          if (/csrf|xsrf|authorization|token|nonce|idempotency/i.test(k)) {
            tokenishHeaders[k] = tinyHash(String(v));
          }
        }
      }

      LOG.fetchCalls.push({
        url, method,
        headers: headerObj ? Object.keys(headerObj).slice(0, 80) : null,
        tokenishHeaderHashes: tokenishHeaders,
        bodyType,
        bodyHash,
        bodyPreview,
        time: Date.now()
      });
    } catch {}
    return origFetch.call(this, input, init);
  };

  function WrappedXHR() {
    const xhr = new OrigXHR();
    let _method = null;
    let _url = null;
    let _headers = {};
    let _bodyHash = null;
    let _bodyPreview = null;

    const origOpen = xhr.open;
    xhr.open = function(method, url, ...rest) {
      _method = (method || "GET").toUpperCase();
      _url = url;
      return origOpen.call(xhr, method, url, ...rest);
    };

    const origSetHeader = xhr.setRequestHeader;
    xhr.setRequestHeader = function(k, v) {
      _headers[String(k)] = String(v);
      return origSetHeader.call(xhr, k, v);
    };

    const origSend = xhr.send;
    xhr.send = function(body) {
      try {
        if (typeof body === "string") {
          _bodyPreview = body.slice(0, 2000);
          _bodyHash = tinyHash(body);
        } else if (body instanceof FormData) {
          _bodyHash = "[FormData]";
        } else {
          _bodyHash = body ? "[non-string]" : null;
        }

        const tokenishHeaderHashes = {};
        for (const [k, v] of Object.entries(_headers)) {
          if (/csrf|xsrf|authorization|token|nonce|idempotency/i.test(k)) {
            tokenishHeaderHashes[k] = tinyHash(String(v));
          }
        }

        LOG.xhrCalls.push({
          url: _url,
          method: _method,
          headerKeys: Object.keys(_headers).slice(0, 80),
          tokenishHeaderHashes,
          bodyHash: _bodyHash,
          bodyPreview: _bodyPreview,
          time: Date.now()
        });
      } catch {}
      return origSend.call(xhr, body);
    };

    return xhr;
  }
  window.XMLHttpRequest = WrappedXHR;

  window.__FORM_FORENSICS__ = {
    get: () => JSON.parse(JSON.stringify(LOG)),
    note: (msg) => LOG.notes.push({ msg: String(msg), time: Date.now() })
  };
})();
`;
}