import { ApiError } from "./validator.js";

const PLAN_LIMITS_PER_MIN = {
  DEMO: 15,
  BASIC: 30,
  PRO: 120,
  ULTRA: 600,
  MEGA: 1200,
};

const MAX_RATE_BUCKETS = 5000;
const rateBuckets = new Map();

export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i += 1) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

function parseDirectApiKeys(raw) {
  if (!raw || typeof raw !== "string") return [];
  return raw
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((entry) => {
      const idx = entry.indexOf(":");
      if (idx > 0) {
        return { key: entry.slice(0, idx).trim(), plan: entry.slice(idx + 1).trim().toUpperCase() || "PRO" };
      }
      return { key: entry, plan: "PRO" };
    });
}

export function authenticateRequest(request, env = {}) {
  const rapidSecret = env.RAPIDAPI_PROXY_SECRET || "";
  const directKeys = parseDirectApiKeys(env.API_KEYS);
  const requireAuth = String(env.REQUIRE_AUTH || "").toLowerCase() === "true";
  const allowPublicDemo = String(env.ALLOW_PUBLIC_DEMO || "true").toLowerCase() !== "false";

  const providedRapid = request.headers.get("x-rapidapi-proxy-secret");
  if (providedRapid !== null) {
    if (rapidSecret && timingSafeEqual(providedRapid, rapidSecret)) {
      const subPlan = (request.headers.get("x-rapidapi-subscription") || "BASIC").toUpperCase();
      const user = request.headers.get("x-rapidapi-user") || "rapidapi-user";
      return {
        authenticated: true,
        mode: "rapidapi",
        plan: PLAN_LIMITS_PER_MIN[subPlan] ? subPlan : "BASIC",
        subject: `rapid:${user}`,
      };
    }
    throw new ApiError(401, "INVALID_RAPIDAPI_SECRET", "Invalid X-RapidAPI-Proxy-Secret header.");
  }

  const authHeader = request.headers.get("authorization") || "";
  const bearerKey = authHeader.toLowerCase().startsWith("bearer ") ? authHeader.slice(7).trim() : null;
  const headerKey = request.headers.get("x-api-key") || bearerKey;

  if (headerKey !== null) {
    for (const entry of directKeys) {
      if (timingSafeEqual(headerKey, entry.key)) {
        return {
          authenticated: true,
          mode: "direct_key",
          plan: PLAN_LIMITS_PER_MIN[entry.plan] ? entry.plan : "PRO",
          subject: `key:${entry.key.slice(0, 8)}`,
        };
      }
    }
    throw new ApiError(401, "INVALID_API_KEY", "Invalid API key supplied.");
  }

  if (requireAuth || !allowPublicDemo) {
    throw new ApiError(401, "UNAUTHORIZED", "Missing credentials. Provide X-API-Key, Bearer token, or RapidAPI headers.");
  }

  const ip =
    request.headers.get("cf-connecting-ip") ||
    (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() ||
    "local";

  return {
    authenticated: false,
    mode: "public_demo",
    plan: "DEMO",
    subject: `ip:${ip}`,
  };
}

export function enforceRateLimit(auth, env = {}, nowMs = Date.now()) {
  const customLimit =
    auth.mode === "public_demo"
      ? Number.parseInt(env.DEMO_RATE_LIMIT_PER_MIN || "", 10)
      : Number.parseInt(env.AUTH_RATE_LIMIT_PER_MIN || "", 10);

  const limit =
    Number.isFinite(customLimit) && customLimit > 0
      ? customLimit
      : PLAN_LIMITS_PER_MIN[auth.plan] || PLAN_LIMITS_PER_MIN.DEMO;

  const windowSec = 60;
  const windowId = Math.floor(nowMs / (windowSec * 1000));
  const resetEpochSec = (windowId + 1) * windowSec;
  const bucketKey = `${auth.subject}:${windowId}`;

  if (rateBuckets.size >= MAX_RATE_BUCKETS) {
    for (const [k, val] of rateBuckets.entries()) {
      if (val.windowId < windowId) rateBuckets.delete(k);
    }
  }

  const current = rateBuckets.get(bucketKey) || { count: 0, windowId };
  current.count += 1;
  rateBuckets.set(bucketKey, current);

  const remaining = Math.max(0, limit - current.count);
  const headers = {
    "X-RateLimit-Limit": String(limit),
    "X-RateLimit-Remaining": String(remaining),
    "X-RateLimit-Reset": String(resetEpochSec),
    "X-Auth-Mode": auth.mode,
  };

  if (current.count > limit) {
    const retryAfter = Math.max(1, resetEpochSec - Math.floor(nowMs / 1000));
    throw new ApiError(429, "RATE_LIMIT_EXCEEDED", `Rate limit exceeded (${limit} req/min for ${auth.plan} tier).`, {
      limit,
      retryAfter,
      headers: { ...headers, "Retry-After": String(retryAfter) },
    });
  }

  return headers;
}

export function resetRateLimitStore() {
  rateBuckets.clear();
}
