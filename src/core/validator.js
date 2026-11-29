import {
  DISPOSABLE_DOMAINS,
  EXPLICIT_DOMAIN_TYPOS,
  FREE_PROVIDERS,
  ROLE_PREFIXES,
  TOP_TYPO_TARGETS,
} from "./data.js";
import {
  detectMxProvider,
  normalizeTxtData,
  parseDmarcRecord,
  parseMxRecords,
  parseSpfRecord,
  queryDoh,
} from "./dns.js";

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const LOCAL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/i;

export class ApiError extends Error {
  constructor(status, code, message, details = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

/**
 * Computes Levenshtein edit distance between two short strings (domain typo detection).
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
function editDistance(a, b) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 2) return 3;
  const dp = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i += 1) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const tmp = dp[j];
      dp[j] =
        a[i - 1] === b[j - 1]
          ? prev
          : 1 + Math.min(prev, dp[j], dp[j - 1]);
      prev = tmp;
    }
  }
  return dp[b.length];
}

/**
 * Suggests a likely typo correction for popular consumer email domains.
 * @param {string} local
 * @param {string} domain
 * @returns {string | null}
 */
export function suggestDidYouMean(local, domain) {
  if (!domain) return null;
  const lower = domain.toLowerCase();
  if (EXPLICIT_DOMAIN_TYPOS[lower]) {
    return `${local}@${EXPLICIT_DOMAIN_TYPOS[lower]}`;
  }
  if (FREE_PROVIDERS.has(lower) || DISPOSABLE_DOMAINS.has(lower)) return null;
  for (const target of TOP_TYPO_TARGETS) {
    if (editDistance(lower, target) === 1) {
      return `${local}@${target}`;
    }
  }
  return null;
}

/**
 * Normalizes and validates a domain name string.
 * @param {string} raw
 * @returns {string}
 */
export function normalizeDomain(raw) {
  if (typeof raw !== "string") {
    throw new ApiError(400, "MISSING_DOMAIN", "Parameter 'domain' is required.");
  }
  let cleaned = raw.trim().toLowerCase();
  if (cleaned.includes("@")) {
    cleaned = cleaned.split("@").pop() || "";
  }
  cleaned = cleaned.replace(/^https?:\/\//, "").split(/[/?#]/)[0].replace(/\.$/, "");
  if (!cleaned || cleaned.length > 253 || !DOMAIN_RE.test(cleaned)) {
    throw new ApiError(400, "INVALID_DOMAIN", "Provided value is not a valid public domain name.");
  }
  return cleaned;
}

/**
 * Validates RFC email syntax and splits into local part, subaddress tag, and domain.
 * @param {string} rawEmail
 */
export function parseEmailSyntax(rawEmail) {
  if (typeof rawEmail !== "string") {
    return { valid: false, reason: "missing_email", normalized: null, local: null, domain: null, subaddress: null };
  }
  const trimmed = rawEmail.trim();
  if (!trimmed || trimmed.length > 254) {
    return { valid: false, reason: "invalid_length", normalized: trimmed, local: null, domain: null, subaddress: null };
  }
  const atIdx = trimmed.lastIndexOf("@");
  if (atIdx <= 0 || atIdx !== trimmed.indexOf("@") || atIdx === trimmed.length - 1) {
    return { valid: false, reason: "invalid_at_syntax", normalized: trimmed, local: null, domain: null, subaddress: null };
  }

  const local = trimmed.slice(0, atIdx);
  const domain = trimmed.slice(atIdx + 1).toLowerCase();

  if (local.length > 64 || local.startsWith(".") || local.endsWith(".") || local.includes("..")) {
    return { valid: false, reason: "invalid_local_part", normalized: trimmed, local, domain, subaddress: null };
  }
  if (!LOCAL_RE.test(local)) {
    return { valid: false, reason: "invalid_local_chars", normalized: trimmed, local, domain, subaddress: null };
  }
  if (domain.length > 253 || !DOMAIN_RE.test(domain)) {
    return { valid: false, reason: "invalid_domain", normalized: trimmed, local, domain, subaddress: null };
  }

  const plusIdx = local.indexOf("+");
  const baseLocal = plusIdx > 0 ? local.slice(0, plusIdx) : local;
  const subaddress = plusIdx > 0 ? local.slice(plusIdx + 1) : null;

  return {
    valid: true,
    reason: null,
    normalized: `${local}@${domain}`,
    local,
    baseLocal: baseLocal.toLowerCase(),
    domain,
    subaddress,
  };
}

/**
 * Fast synchronous classification of a domain (disposable / free provider).
 * @param {string} rawDomain
 */
export function classifyDomain(rawDomain) {
  const domain = normalizeDomain(rawDomain);
  const parts = domain.split(".");
  let isDisposable = DISPOSABLE_DOMAINS.has(domain);
  let matchedRule = isDisposable ? domain : null;

  // Also check parent domain for subdomain throwaways (e.g. sub.mailinator.com)
  if (!isDisposable && parts.length > 2) {
    const parent = parts.slice(-2).join(".");
    if (DISPOSABLE_DOMAINS.has(parent)) {
      isDisposable = true;
      matchedRule = parent;
    }
  }

  const isFreeProvider = FREE_PROVIDERS.has(domain);
  return {
    domain,
    isDisposable,
    isFreeProvider,
    isCorporate: !isDisposable && !isFreeProvider,
    matchedRule,
  };
}

/**
 * Performs a full DNS email deliverability & security audit for a domain.
 * @param {string} rawDomain
 * @param {{ fetchImpl?: typeof fetch }} [options]
 */
export async function auditDomain(rawDomain, options = {}) {
  const domain = normalizeDomain(rawDomain);
  const classification = classifyDomain(domain);

  const [mxRes, txtRes, dmarcRes, aRes, bimiRes, mtaStsRes] = await Promise.all([
    queryDoh(domain, "MX", options),
    queryDoh(domain, "TXT", options),
    queryDoh(`_dmarc.${domain}`, "TXT", options),
    queryDoh(domain, "A", options),
    queryDoh(`default._bimi.${domain}`, "TXT", options),
    queryDoh(`_mta-sts.${domain}`, "TXT", options),
  ]);

  const mxRecords = parseMxRecords(mxRes.answers);
  const mxProvider = detectMxProvider(mxRecords);
  const hasMx = mxRecords.length > 0;
  const hasA = aRes.answers.some((a) => a.type === 1);
  const nxdomain = mxRes.status === 3 && aRes.status === 3;

  const rootTxt = txtRes.answers
    .filter((a) => a.type === 16)
    .map((a) => normalizeTxtData(a.data))
    .filter(Boolean);
  const dmarcTxt = dmarcRes.answers
    .filter((a) => a.type === 16)
    .map((a) => normalizeTxtData(a.data))
    .filter(Boolean);
  const bimiTxt = bimiRes.answers
    .filter((a) => a.type === 16)
    .map((a) => normalizeTxtData(a.data))
    .find((t) => /^v=BIMI1/i.test(t)) || null;
  const mtaStsTxt = mtaStsRes.answers
    .filter((a) => a.type === 16)
    .map((a) => normalizeTxtData(a.data))
    .find((t) => /^v=STSv1/i.test(t)) || null;

  const spf = parseSpfRecord(rootTxt);
  const dmarc = parseDmarcRecord(dmarcTxt);

  // Transparent 0-100 deliverability & security score
  let securityScore = 0;
  const recommendations = [];

  if (hasMx) {
    securityScore += 30;
  } else {
    recommendations.push("Configure MX records so the domain can receive mail reliably.");
  }

  if (spf.present) {
    securityScore += spf.policy === "fail" ? 30 : spf.policy === "softfail" ? 25 : 15;
    if (spf.policy === "pass_all") {
      securityScore -= 10;
      recommendations.push("Tighten SPF policy from +all to ~all or -all.");
    }
    if (spf.lookupCount > 10) {
      securityScore -= 10;
      recommendations.push("Reduce SPF DNS lookup count to <= 10 to avoid permerror.");
    }
  } else {
    recommendations.push("Publish an SPF TXT record (v=spf1 ... ~all or -all).");
  }

  if (dmarc.present) {
    securityScore += dmarc.policy === "reject" ? 30 : dmarc.policy === "quarantine" ? 25 : 15;
    if (dmarc.policy === "none") {
      recommendations.push("Upgrade DMARC policy from p=none to p=quarantine or p=reject once reports are clean.");
    }
  } else {
    recommendations.push("Publish a DMARC TXT record at _dmarc." + domain + ".");
  }

  if (mtaStsTxt) securityScore += 5;
  if (bimiTxt) securityScore += 5;

  securityScore = Math.max(0, Math.min(100, securityScore));
  const securityGrade =
    securityScore >= 95
      ? "A+"
      : securityScore >= 85
      ? "A"
      : securityScore >= 70
      ? "B"
      : securityScore >= 55
      ? "C"
      : securityScore >= 35
      ? "D"
      : "F";

  return {
    domain,
    exists: !nxdomain && (hasMx || hasA || rootTxt.length > 0),
    canReceiveMail: hasMx || (!nxdomain && hasA),
    classification,
    mx: {
      present: hasMx,
      provider: mxProvider,
      records: mxRecords,
    },
    spf,
    dmarc,
    bimi: { present: Boolean(bimiTxt), raw: bimiTxt },
    mtaSts: { present: Boolean(mtaStsTxt), raw: mtaStsTxt },
    securityScore,
    securityGrade,
    recommendations,
  };
}

/**
 * Validates a single email address using syntax, typo, classification, and DNS records.
 * Accepts an optional pre-fetched domainAudit map for deduplicated batch validation.
 * @param {string} rawEmail
 * @param {{ fetchImpl?: typeof fetch, domainCache?: Map<string, object> }} [options]
 */
export async function validateEmail(rawEmail, options = {}) {
  const syntax = parseEmailSyntax(rawEmail);
  if (!syntax.valid) {
    return {
      email: typeof rawEmail === "string" ? rawEmail.trim() : "",
      normalized: syntax.normalized,
      valid: false,
      deliverability: "undeliverable",
      score: 0,
      didYouMean: null,
      syntax: { valid: false, reason: syntax.reason, local: syntax.local, domain: syntax.domain, subaddress: null },
      classification: { isDisposable: false, isFreeProvider: false, isRoleAccount: false, isCorporate: false },
      dns: null,
      risks: [syntax.reason || "invalid_syntax"],
    };
  }

  const didYouMean = suggestDidYouMean(syntax.local, syntax.domain);
  const isRoleAccount = ROLE_PREFIXES.has(syntax.baseLocal);

  let domainAudit = options.domainCache?.get(syntax.domain);
  if (!domainAudit) {
    domainAudit = await auditDomain(syntax.domain, options);
    if (options.domainCache) {
      options.domainCache.set(syntax.domain, domainAudit);
    }
  }

  const { isDisposable, isFreeProvider, isCorporate } = domainAudit.classification;
  const risks = [];
  let score = 100;

  if (!domainAudit.exists) {
    risks.push("domain_not_found");
    score = 0;
  } else if (!domainAudit.mx.present) {
    risks.push("missing_mx");
    score -= domainAudit.canReceiveMail ? 45 : 85;
  }

  if (isDisposable) {
    risks.push("disposable_domain");
    score -= 70;
  }
  if (didYouMean) {
    risks.push("possible_typo");
    score -= 40;
  }
  if (isRoleAccount) {
    risks.push("role_account");
    score -= 10;
  }
  if (!domainAudit.spf.present) {
    risks.push("missing_spf");
    score -= 5;
  }
  if (!domainAudit.dmarc.present) {
    risks.push("missing_dmarc");
    score -= 5;
  }

  score = Math.max(0, Math.min(100, score));

  let deliverability = "deliverable";
  if (!domainAudit.exists || (!domainAudit.mx.present && !domainAudit.canReceiveMail)) {
    deliverability = "undeliverable";
  } else if (isDisposable || didYouMean || !domainAudit.mx.present || score < 70) {
    deliverability = "risky";
  }

  const valid = deliverability === "deliverable" || (deliverability === "risky" && !isDisposable && !didYouMean && domainAudit.mx.present);

  return {
    email: rawEmail.trim(),
    normalized: syntax.normalized,
    valid,
    deliverability,
    score,
    didYouMean,
    syntax: {
      valid: true,
      reason: null,
      local: syntax.local,
      domain: syntax.domain,
      subaddress: syntax.subaddress,
    },
    classification: {
      isDisposable,
      isFreeProvider,
      isRoleAccount,
      isCorporate,
    },
    dns: {
      domainExists: domainAudit.exists,
      hasMx: domainAudit.mx.present,
      mxProvider: domainAudit.mx.provider,
      mxRecords: domainAudit.mx.records.slice(0, 5),
      hasSpf: domainAudit.spf.present,
      spfPolicy: domainAudit.spf.policy,
      hasDmarc: domainAudit.dmarc.present,
      dmarcPolicy: domainAudit.dmarc.policy,
    },
    risks,
  };
}

/**
 * Batch validates up to 25 emails with deduplicated parallel DNS lookups per domain.
 * @param {string[]} emails
 * @param {{ fetchImpl?: typeof fetch }} [options]
 */
export async function validateBatchEmails(emails, options = {}) {
  if (!Array.isArray(emails) || emails.length === 0) {
    throw new ApiError(400, "MISSING_EMAILS", "JSON body must contain a non-empty 'emails' array.");
  }
  if (emails.length > 25) {
    throw new ApiError(400, "BATCH_LIMIT_EXCEEDED", "Maximum 25 emails per batch request.");
  }

  // Pre-warm unique valid domains in parallel
  const uniqueDomains = new Set();
  for (const raw of emails) {
    const parsed = parseEmailSyntax(raw);
    if (parsed.valid && parsed.domain) uniqueDomains.add(parsed.domain);
  }

  const domainCache = new Map();
  await Promise.all(
    Array.from(uniqueDomains).map(async (domain) => {
      const audit = await auditDomain(domain, options);
      domainCache.set(domain, audit);
    })
  );

  const results = await Promise.all(
    emails.map((email) => validateEmail(email, { ...options, domainCache }))
  );

  const summary = {
    total: results.length,
    deliverable: results.filter((r) => r.deliverability === "deliverable").length,
    risky: results.filter((r) => r.deliverability === "risky").length,
    undeliverable: results.filter((r) => r.deliverability === "undeliverable").length,
    disposable: results.filter((r) => r.classification.isDisposable).length,
    uniqueDomainsChecked: uniqueDomains.size,
  };

  return { summary, results };
}
