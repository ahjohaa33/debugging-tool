import crypto from "crypto";

export function sha256Short(input) {
  return crypto.createHash("sha256").update(String(input)).digest("hex").slice(0, 16);
}

export function safeJsonParse(s) {
  try { return JSON.parse(s); } catch { return null; }
}

export function normalizeUrl(u, base) {
  try { return new URL(u, base).toString(); } catch { return u; }
}

export function classifyContentType(headers) {
  const ct = (headers["content-type"] || headers["Content-Type"] || "").toLowerCase();
  if (ct.includes("application/x-www-form-urlencoded")) return "application/x-www-form-urlencoded";
  if (ct.includes("multipart/form-data")) return "multipart/form-data";
  if (ct.includes("application/json")) return "application/json";
  return ct || "unknown";
}

export function looksLikeGraphQL(url, headers, postData) {
  const u = (url || "").toLowerCase();
  const ct = (headers?.["content-type"] || "").toLowerCase();
  const body = postData || "";
  return u.includes("graphql") || (ct.includes("application/json") && body.includes("\"query\""));
}

export function tokenNameHeuristic(name = "") {
  const n = name.toLowerCase();
  const hits = [];
  const patterns = [
    { key: "csrf", re: /csrf|xsrf|_token|anti[-_ ]?forgery|requestverificationtoken/i },
    { key: "nonce", re: /nonce/i },
    { key: "state", re: /\bstate\b/i },
    { key: "idempotency", re: /idempotency/i },
    { key: "auth", re: /authorization|bearer|session/i }
  ];
  for (const p of patterns) if (p.re.test(n)) hits.push(p.key);
  return hits;
}

export function valueShape(value = "") {
  const v = String(value);
  if (v.length >= 20 && /^[A-Za-z0-9\-_\.]+$/.test(v)) return "token-like string";
  if (v.length >= 10) return "opaque-ish";
  return "short";
}