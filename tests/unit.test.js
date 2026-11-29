import test from "node:test";
import assert from "node:assert/strict";

import {
  classifyDomain,
  parseEmailSyntax,
  suggestDidYouMean,
  validateBatchEmails,
  validateEmail,
} from "../src/core/validator.js";
import { detectMxProvider, parseDmarcRecord, parseMxRecords, parseSpfRecord } from "../src/core/dns.js";
import { authenticateRequest, enforceRateLimit, resetRateLimitStore } from "../src/core/guard.js";
import { clearMemoryCache } from "../src/core/cache.js";
import { handleApiRequest } from "../src/core/handlers.js";

test("Syntax parser & typo detector handle valid, subaddressed, invalid, and typo emails", () => {
  const ok = parseEmailSyntax("Alice+news@Stripe.COM");
  assert.equal(ok.valid, true);
  assert.equal(ok.domain, "stripe.com");
  assert.equal(ok.subaddress, "news");
  assert.equal(ok.baseLocal, "alice");

  assert.equal(parseEmailSyntax("bad..dot@example.com").valid, false);
  assert.equal(parseEmailSyntax("no-at-sign").valid, false);

  assert.equal(suggestDidYouMean("john", "gmial.com"), "john@gmail.com");
  assert.equal(suggestDidYouMean("john", "outlok.com"), "john@outlook.com");
  assert.equal(suggestDidYouMean("john", "gmail.com"), null);
});

test("Disposable & free provider classifier catches burner domains and subdomains", () => {
  const disp = classifyDomain("mailinator.com");
  assert.equal(disp.isDisposable, true);
  assert.equal(disp.isCorporate, false);

  const subDisp = classifyDomain("team.yopmail.com");
  assert.equal(subDisp.isDisposable, true);

  const free = classifyDomain("gmail.com");
  assert.equal(free.isFreeProvider, true);
  assert.equal(free.isDisposable, false);

  const corp = classifyDomain("stripe.com");
  assert.equal(corp.isCorporate, true);
});

test("DNS parsers sort MX, detect provider, and parse SPF & DMARC policies", () => {
  const mx = parseMxRecords([
    { type: 15, data: "10 alt1.aspmx.l.google.com." },
    { type: 15, data: "1 aspmx.l.google.com." },
  ]);
  assert.equal(mx[0].priority, 1);
  assert.equal(detectMxProvider(mx), "Google Workspace / Gmail");

  const spf = parseSpfRecord(["v=spf1 include:_spf.google.com include:sendgrid.net -all"]);
  assert.equal(spf.present, true);
  assert.equal(spf.policy, "fail");
  assert.equal(spf.lookupCount, 2);
  assert.deepEqual(spf.includes, ["_spf.google.com", "sendgrid.net"]);

  const dmarc = parseDmarcRecord(["v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@acme.com"]);
  assert.equal(dmarc.present, true);
  assert.equal(dmarc.policy, "reject");
  assert.equal(dmarc.subdomainPolicy, "quarantine");
  assert.deepEqual(dmarc.rua, ["mailto:dmarc@acme.com"]);
});

test("validateEmail & validateBatchEmails deduplicate DNS lookups and score risks accurately", async () => {
  let dohCalls = 0;
  const mockDoh = async (urlStr) => {
    dohCalls += 1;
    const u = new URL(urlStr);
    const name = u.searchParams.get("name");
    const type = u.searchParams.get("type");
    if (name === "acme.io" && type === "MX") {
      return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 15, data: "10 aspmx.l.google.com." }] }));
    }
    if (name === "acme.io" && type === "TXT") {
      return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 16, data: '"v=spf1 include:_spf.google.com -all"' }] }));
    }
    if (name === "_dmarc.acme.io" && type === "TXT") {
      return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject"' }] }));
    }
    if (name === "mailinator.com" && type === "MX") {
      return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 15, data: "10 mxa.mailinator.com." }] }));
    }
    return new Response(JSON.stringify({ Status: 0, Answer: [] }));
  };

  const single = await validateEmail("support@acme.io", { fetchImpl: mockDoh });
  assert.equal(single.valid, true);
  assert.equal(single.deliverability, "deliverable");
  assert.equal(single.classification.isRoleAccount, true);
  assert.equal(single.dns.mxProvider, "Google Workspace / Gmail");

  dohCalls = 0;
  const batch = await validateBatchEmails(
    ["alice@acme.io", "bob@acme.io", "carol@acme.io", "throwaway@mailinator.com", "bad-email"],
    { fetchImpl: mockDoh }
  );
  assert.equal(batch.summary.total, 5);
  assert.equal(batch.summary.uniqueDomainsChecked, 2);
  assert.equal(batch.summary.disposable, 1);
  assert.equal(batch.summary.undeliverable, 1);
  // 2 unique domains * 6 DNS query types = 12 DoH calls (not 4 * 6 = 24)
  assert.equal(dohCalls, 12);
});

test("Auth guard, rate limit, caching, and API router work end-to-end", async () => {
  resetRateLimitStore();
  clearMemoryCache();

  const strictEnv = { REQUIRE_AUTH: "true", RAPIDAPI_PROXY_SECRET: "sec-123" };
  assert.throws(() => authenticateRequest(new Request("https://api.test/v1/disposable?domain=gmail.com"), strictEnv));

  const auth = authenticateRequest(
    new Request("https://api.test/v1/disposable?domain=gmail.com", {
      headers: { "X-RapidAPI-Proxy-Secret": "sec-123", "X-RapidAPI-Subscription": "PRO" },
    }),
    strictEnv
  );
  assert.equal(auth.mode, "rapidapi");
  assert.equal(auth.plan, "PRO");

  const r1 = await handleApiRequest(new Request("https://api.test/v1/disposable?domain=mailinator.com"));
  assert.equal(r1.status, 200);
  assert.equal(r1.headers.get("X-Cache"), "MISS");
  const j1 = await r1.json();
  assert.equal(j1.data.isDisposable, true);

  const r2 = await handleApiRequest(new Request("https://api.test/v1/disposable?domain=mailinator.com"));
  assert.equal(r2.headers.get("X-Cache"), "HIT");

  // Rate limit check
  const demoAuth = { mode: "public_demo", plan: "DEMO", subject: "ip:9.9.9.9" };
  enforceRateLimit(demoAuth, { DEMO_RATE_LIMIT_PER_MIN: "1" }, 1_700_000_000_000);
  assert.throws(() => enforceRateLimit(demoAuth, { DEMO_RATE_LIMIT_PER_MIN: "1" }, 1_700_000_001_000));
});
