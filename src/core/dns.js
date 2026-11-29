/**
 * DNS-over-HTTPS (DoH) resolver and SPF/DMARC/MX/BIMI/MTA-STS record parsers.
 * Uses Cloudflare 1.1.1.1 DoH with Google DoH fallback for edge-native zero-proxy speed.
 */

import { MX_PROVIDER_SIGNATURES } from "./data.js";

const DOH_ENDPOINTS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/resolve",
];

/**
 * Executes a DNS-over-HTTPS JSON query with timeout and provider fallback.
 * @param {string} name
 * @param {'MX'|'TXT'|'A'|'AAAA'} type
 * @param {{ fetchImpl?: typeof fetch, timeoutMs?: number }} [options]
 * @returns {Promise<{ status: number, answers: Array<{ name: string, type: number, TTL: number, data: string }> }>}
 */
export async function queryDoh(name, type, options = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 4000;

  let lastError = null;
  for (const endpoint of DOH_ENDPOINTS) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort("DOH_TIMEOUT"), timeoutMs);
    try {
      const url = `${endpoint}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
      const res = await fetchImpl(url, {
        method: "GET",
        signal: controller.signal,
        headers: {
          Accept: "application/dns-json",
          "User-Agent": "MailCheckEdge/1.0",
        },
      });
      if (!res.ok) {
        lastError = new Error(`DoH HTTP ${res.status}`);
        continue;
      }
      const json = await res.json();
      return {
        status: typeof json.Status === "number" ? json.Status : 0,
        answers: Array.isArray(json.Answer) ? json.Answer : [],
      };
    } catch (err) {
      lastError = err;
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    status: -1,
    answers: [],
    error: lastError?.message || "dns_lookup_failed",
  };
}

/**
 * Strips outer quotes and joins chunked TXT strings cleanly.
 * @param {string} raw
 * @returns {string}
 */
export function normalizeTxtData(raw) {
  if (!raw || typeof raw !== "string") return "";
  // DNS JSON TXT records often arrive as "\"part1\" \"part2\""
  const chunks = raw.match(/"(?:\\.|[^"\\])*"/g);
  if (chunks && chunks.length > 0) {
    return chunks.map((c) => c.slice(1, -1).replace(/\\"/g, '"')).join("");
  }
  return raw.replace(/^"|"$/g, "").trim();
}

/**
 * Parses MX answers into sorted { priority, exchange } objects.
 * @param {Array<{ type: number, data: string }>} answers
 */
export function parseMxRecords(answers) {
  const records = [];
  for (const ans of answers) {
    if (ans.type !== 15 && ans.type !== "MX") continue;
    const parts = String(ans.data || "").trim().split(/\s+/);
    if (parts.length < 2) continue;
    const priority = Number.parseInt(parts[0], 10);
    const exchange = parts[1].replace(/\.$/, "").toLowerCase();
    if (!Number.isNaN(priority) && exchange && exchange !== ".") {
      records.push({ priority, exchange });
    }
  }
  records.sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange));
  return records;
}

/**
 * Identifies the primary mail provider from sorted MX hostnames.
 * @param {Array<{ exchange: string }>} mxRecords
 * @returns {string | null}
 */
export function detectMxProvider(mxRecords) {
  for (const rec of mxRecords) {
    for (const sig of MX_PROVIDER_SIGNATURES) {
      if (sig.pattern.test(rec.exchange)) {
        return sig.name;
      }
    }
  }
  return mxRecords.length > 0 ? "Custom / Self-Hosted MX" : null;
}

/**
 * Parses an SPF TXT record (`v=spf1 ...`).
 * @param {string[]} txtRecords
 */
export function parseSpfRecord(txtRecords) {
  const spfRaw = txtRecords.find((r) => /^v=spf1(?:\s|$)/i.test(r.trim())) || null;
  if (!spfRaw) {
    return { present: false, raw: null, policy: null, includes: [], lookupCount: 0, warnings: ["missing_spf"] };
  }

  const tokens = spfRaw.trim().split(/\s+/).slice(1);
  const includes = [];
  let policy = "neutral";
  let lookupCount = 0;

  for (const tok of tokens) {
    const lower = tok.toLowerCase();
    if (lower.startsWith("include:")) {
      includes.push(tok.slice(8));
      lookupCount += 1;
    } else if (
      lower.startsWith("a:") ||
      lower === "a" ||
      lower.startsWith("mx:") ||
      lower === "mx" ||
      lower.startsWith("ptr") ||
      lower.startsWith("exists:") ||
      lower.startsWith("redirect=")
    ) {
      lookupCount += 1;
    } else if (lower === "-all") {
      policy = "fail";
    } else if (lower === "~all") {
      policy = "softfail";
    } else if (lower === "?all") {
      policy = "neutral";
    } else if (lower === "+all" || lower === "all") {
      policy = "pass_all";
    }
  }

  const warnings = [];
  if (lookupCount > 10) warnings.push("spf_exceeds_10_dns_lookups");
  if (policy === "pass_all") warnings.push("spf_permits_all_senders");

  return {
    present: true,
    raw: spfRaw,
    policy,
    includes,
    lookupCount,
    warnings,
  };
}

/**
 * Parses a DMARC TXT record (`v=DMARC1; ...`).
 * @param {string[]} txtRecords
 */
export function parseDmarcRecord(txtRecords) {
  const raw = txtRecords.find((r) => /^v=DMARC1\s*;/i.test(r.trim())) || null;
  if (!raw) {
    return {
      present: false,
      raw: null,
      policy: null,
      subdomainPolicy: null,
      pct: null,
      rua: [],
      ruf: [],
      warnings: ["missing_dmarc"],
    };
  }

  const tags = {};
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    if (k) tags[k] = v;
  }

  const policy = (tags.p || "").toLowerCase() || null;
  const subdomainPolicy = (tags.sp || policy || "").toLowerCase() || null;
  const pct = tags.pct ? Number.parseInt(tags.pct, 10) : 100;
  const rua = tags.rua ? tags.rua.split(",").map((s) => s.trim()).filter(Boolean) : [];
  const ruf = tags.ruf ? tags.ruf.split(",").map((s) => s.trim()).filter(Boolean) : [];

  const warnings = [];
  if (policy === "none") warnings.push("dmarc_policy_monitor_only");
  if (!policy) warnings.push("dmarc_missing_policy_tag");

  return {
    present: true,
    raw,
    policy,
    subdomainPolicy,
    pct: Number.isFinite(pct) ? pct : 100,
    rua,
    ruf,
    warnings,
  };
}
