import { handleApiRequest } from "./core/handlers.js";

export default {
  async fetch(request, env, ctx) {
    const apiRes = await handleApiRequest(request, env, ctx, {
      runtime: "cloudflare-workers",
    });
    if (apiRes) return apiRes;

    if (env?.ASSETS && typeof env.ASSETS.fetch === "function") {
      const assetRes = await env.ASSETS.fetch(request);
      if (assetRes.status !== 404) return assetRes;
    }

    return new Response(
      JSON.stringify({
        ok: false,
        error: { code: "NOT_FOUND", message: "Route not found. See /openapi.json." },
      }),
      {
        status: 404,
        headers: { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*" },
      }
    );
  },
};
