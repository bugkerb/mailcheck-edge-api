import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(__dirname, "..");
const PORT = 18799;
const BASE_URL = `http://127.0.0.1:${PORT}`;

let proc = null;

async function waitForReady(url, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${url}/health`);
      if (res.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("wrangler dev failed to start in time");
}

before(async () => {
  const bin = resolve(projectRoot, "node_modules/.bin/wrangler");
  proc = spawn(bin, ["dev", "--ip", "127.0.0.1", "--port", String(PORT), "--log-level", "error"], {
    cwd: projectRoot,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
  });
  await waitForReady(BASE_URL);
});

after(() => {
  if (proc && !proc.killed) proc.kill("SIGTERM");
});

test("Wrangler workerd serves /health, /openapi.json, and static landing /", async () => {
  const h = await (await fetch(`${BASE_URL}/health`)).json();
  assert.equal(h.ok, true);
  assert.equal(h.service, "mailcheck-edge-api");

  const oa = await (await fetch(`${BASE_URL}/openapi.json`)).json();
  assert.equal(oa.openapi, "3.0.3");
  assert.ok(oa.paths["/v1/validate"]);

  const html = await (await fetch(`${BASE_URL}/`)).text();
  assert.match(html, /MailCheck Edge API/);
});

test("Live DNS 1: hello@stripe.com returns deliverable + MX + SPF + DMARC + cache HIT", async () => {
  const r1 = await fetch(`${BASE_URL}/v1/validate?email=${encodeURIComponent("hello@stripe.com")}`);
  assert.equal(r1.status, 200);
  const j1 = await r1.json();
  assert.equal(j1.ok, true);
  assert.equal(j1.data.valid, true);
  assert.equal(j1.data.dns.hasMx, true);
  assert.equal(j1.data.dns.hasSpf, true);
  assert.equal(j1.data.dns.hasDmarc, true);

  const r2 = await fetch(`${BASE_URL}/v1/validate?email=${encodeURIComponent("hello@stripe.com")}`);
  assert.equal(r2.headers.get("X-Cache"), "HIT");
});

test("Live DNS 2: test@mailinator.com flagged disposable + user@gmial.com typo suggested", async () => {
  const d = await (await fetch(`${BASE_URL}/v1/validate?email=test@mailinator.com`)).json();
  assert.equal(d.data.classification.isDisposable, true);
  assert.ok(d.data.risks.includes("disposable_domain"));

  const t = await (await fetch(`${BASE_URL}/v1/validate?email=user@gmial.com`)).json();
  assert.equal(t.data.didYouMean, "user@gmail.com");
});

test("Live DNS 3: /v1/domain?domain=github.com & POST /v1/validate/batch", async () => {
  const dom = await (await fetch(`${BASE_URL}/v1/domain?domain=github.com`)).json();
  assert.equal(dom.ok, true);
  assert.equal(dom.data.mx.present, true);
  assert.ok(dom.data.securityScore >= 70);

  const batchRes = await fetch(`${BASE_URL}/v1/validate/batch`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ emails: ["hello@stripe.com", "nope@mailinator.com", "invalid-email"] }),
  });
  assert.equal(batchRes.status, 200);
  const batch = await batchRes.json();
  assert.equal(batch.data.summary.total, 3);
  assert.equal(batch.data.summary.disposable, 1);
});
