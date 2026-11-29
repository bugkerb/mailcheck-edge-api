const MEMORY_CACHE = new Map();
const MAX_MEMORY_ITEMS = 300;

export function buildCacheKeyUrl(reqUrl) {
  const sorted = new URLSearchParams();
  const keys = Array.from(reqUrl.searchParams.keys())
    .filter((k) => k !== "refresh")
    .sort();
  for (const key of keys) {
    sorted.set(key, (reqUrl.searchParams.get(key) || "").trim().toLowerCase());
  }
  return `https://cache.mailcheck.edge${reqUrl.pathname}?${sorted.toString()}`;
}

export async function readCachedResponse(cacheKeyUrl) {
  if (typeof caches !== "undefined" && caches.default) {
    try {
      const hit = await caches.default.match(new Request(cacheKeyUrl));
      if (hit) return hit;
    } catch {
      // ignore
    }
  }
  const mem = MEMORY_CACHE.get(cacheKeyUrl);
  if (mem) {
    if (Date.now() < mem.expiresAt) {
      return new Response(mem.body, { status: mem.status, headers: new Headers(mem.headers) });
    }
    MEMORY_CACHE.delete(cacheKeyUrl);
  }
  return null;
}

export async function writeCachedResponse(cacheKeyUrl, response, ttlSeconds = 300, ctx = {}) {
  const bodyText = await response.clone().text();
  const headersObj = {};
  response.headers.forEach((v, k) => {
    headersObj[k] = v;
  });
  headersObj["Cache-Control"] = `public, max-age=${ttlSeconds}`;

  if (typeof caches !== "undefined" && caches.default) {
    const cacheResp = new Response(bodyText, { status: response.status, headers: headersObj });
    const putPromise = caches.default.put(new Request(cacheKeyUrl), cacheResp).catch(() => {});
    if (typeof ctx?.waitUntil === "function") ctx.waitUntil(putPromise);
    else await putPromise;
  }

  if (MEMORY_CACHE.size >= MAX_MEMORY_ITEMS) {
    const oldest = MEMORY_CACHE.keys().next().value;
    if (oldest) MEMORY_CACHE.delete(oldest);
  }
  MEMORY_CACHE.set(cacheKeyUrl, {
    body: bodyText,
    status: response.status,
    headers: headersObj,
    expiresAt: Date.now() + ttlSeconds * 1000,
  });
}

export function clearMemoryCache() {
  MEMORY_CACHE.clear();
}
