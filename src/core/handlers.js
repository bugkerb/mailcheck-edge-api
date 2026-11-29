import { ApiError, auditDomain, classifyDomain, validateBatchEmails, validateEmail } from "./validator.js";
import { authenticateRequest, enforceRateLimit } from "./guard.js";
import { buildCacheKeyUrl, readCachedResponse, writeCachedResponse } from "./cache.js";
import { buildOpenApiSpec } from "../docs/openapi.js";

const API_VERSION = "1.0.0";
const CACHE_TTL_SECONDS = 300;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, X-API-Key, X-RapidAPI-Key, X-RapidAPI-Host, X-RapidAPI-Proxy-Secret",
  "Access-Control-Expose-Headers":
    "X-Request-Id, X-Cache, X-Auth-Mode, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset",
  "Access-Control-Max-Age": "86400",
};

function createRequestId() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID().slice(0, 12);
  }
  return Math.random().toString(36).slice(2, 14);
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

async function readJsonBody(request) {
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) {
    throw new ApiError(400, "INVALID_CONTENT_TYPE", "POST requests require Content-Type: application/json.");
  }
  try {
    return (await request.json()) || {};
  } catch {
    throw new ApiError(400, "INVALID_JSON", "Malformed JSON request body.");
  }
}

export async function handleApiRequest(request, env = {}, ctx = {}, runtimeOpts = {}) {
  const requestId = createRequestId();
  const reqUrl = new URL(request.url);
  const path = reqUrl.pathname.replace(/\/+$/, "") || "/";

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (path === "/health" && request.method === "GET") {
    return jsonResponse(
      {
        ok: true,
        service: "mailcheck-edge-api",
        version: API_VERSION,
        runtime: runtimeOpts.runtime || "cloudflare-workers",
        timestamp: new Date().toISOString(),
      },
      200,
      { "X-Request-Id": requestId }
    );
  }

  if (path === "/openapi.json" && request.method === "GET") {
    return jsonResponse(buildOpenApiSpec(reqUrl.origin), 200, {
      "X-Request-Id": requestId,
      "Cache-Control": "public, max-age=3600",
    });
  }

  const allowedRoutes = new Set(["/v1/validate", "/v1/validate/batch", "/v1/domain", "/v1/disposable"]);
  if (!allowedRoutes.has(path)) {
    return null;
  }

  let rateHeaders = {};
  const startedAt = Date.now();

  try {
    const auth = authenticateRequest(request, env);
    rateHeaders = enforceRateLimit(auth, env);

    const isGet = request.method === "GET";
    const refresh = (reqUrl.searchParams.get("refresh") || "").toLowerCase() === "true";
    const cacheKeyUrl = buildCacheKeyUrl(reqUrl);

    if (isGet && !refresh && path !== "/v1/validate/batch") {
      const cached = await readCachedResponse(cacheKeyUrl);
      if (cached) {
        const headers = new Headers(cached.headers);
        Object.entries(CORS_HEADERS).forEach(([k, v]) => headers.set(k, v));
        Object.entries(rateHeaders).forEach(([k, v]) => headers.set(k, v));
        headers.set("X-Cache", "HIT");
        headers.set("X-Request-Id", requestId);
        try {
          const parsed = await cached.json();
          if (parsed?.meta) {
            parsed.meta.cached = true;
            parsed.meta.requestId = requestId;
          }
          return new Response(JSON.stringify(parsed, null, 2), { status: cached.status, headers });
        } catch {
          return new Response(cached.body, { status: cached.status, headers });
        }
      }
    }

    let data;
    if (path === "/v1/validate") {
      if (request.method !== "GET" && request.method !== "POST") {
        throw new ApiError(405, "METHOD_NOT_ALLOWED", "Use GET or POST for /v1/validate.");
      }
      const body = request.method === "POST" ? await readJsonBody(request) : {};
      const email = reqUrl.searchParams.get("email") ?? body.email;
      if (!email) {
        throw new ApiError(400, "MISSING_EMAIL", "Query parameter 'email' (or JSON body.email) is required.");
      }
      data = await validateEmail(email, { fetchImpl: runtimeOpts.fetchImpl });
    } else if (path === "/v1/validate/batch") {
      if (request.method !== "POST") {
        throw new ApiError(405, "METHOD_NOT_ALLOWED", "Use POST with JSON body { \"emails\": [...] }.");
      }
      const body = await readJsonBody(request);
      data = await validateBatchEmails(body.emails, { fetchImpl: runtimeOpts.fetchImpl });
    } else if (path === "/v1/domain") {
      if (request.method !== "GET" && request.method !== "POST") {
        throw new ApiError(405, "METHOD_NOT_ALLOWED", "Use GET or POST for /v1/domain.");
      }
      const body = request.method === "POST" ? await readJsonBody(request) : {};
      const domain = reqUrl.searchParams.get("domain") ?? body.domain;
      data = await auditDomain(domain, { fetchImpl: runtimeOpts.fetchImpl });
    } else if (path === "/v1/disposable") {
      if (request.method !== "GET" && request.method !== "POST") {
        throw new ApiError(405, "METHOD_NOT_ALLOWED", "Use GET or POST for /v1/disposable.");
      }
      const body = request.method === "POST" ? await readJsonBody(request) : {};
      const target = reqUrl.searchParams.get("domain") ?? reqUrl.searchParams.get("email") ?? body.domain ?? body.email;
      data = classifyDomain(target);
    }

    const payload = {
      ok: true,
      data,
      meta: {
        requestId,
        cached: false,
        durationMs: Date.now() - startedAt,
        timestamp: new Date().toISOString(),
      },
    };

    const response = jsonResponse(payload, 200, {
      ...rateHeaders,
      "X-Cache": "MISS",
      "X-Request-Id": requestId,
      "Cache-Control": isGet ? `public, max-age=${CACHE_TTL_SECONDS}` : "no-store",
    });

    if (isGet) {
      await writeCachedResponse(cacheKeyUrl, response, CACHE_TTL_SECONDS, ctx);
    }
    return response;
  } catch (err) {
    if (err instanceof ApiError) {
      const extra = { ...rateHeaders, ...(err.details?.headers || {}), "X-Request-Id": requestId };
      const cleanDetails = { ...err.details };
      delete cleanDetails.headers;
      return jsonResponse(
        {
          ok: false,
          error: {
            code: err.code,
            message: err.message,
            ...(Object.keys(cleanDetails).length > 0 ? { details: cleanDetails } : {}),
          },
          meta: { requestId, timestamp: new Date().toISOString() },
        },
        err.status,
        extra
      );
    }
    return jsonResponse(
      {
        ok: false,
        error: { code: "INTERNAL_ERROR", message: "Unexpected edge processing error." },
        meta: { requestId, timestamp: new Date().toISOString() },
      },
      500,
      { ...rateHeaders, "X-Request-Id": requestId }
    );
  }
}
