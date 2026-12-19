import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

// Load security-engine.js in an isolated harness with mocked @forge/api and @forge/resolver
const enginePath = path.resolve(import.meta.dirname, "../src/security-engine.js");
const rawSrc = fs.readFileSync(enginePath, "utf8");

function loadEngine(mockRequestJira) {
  const transformed = rawSrc
    .replace(/import\s+api,\s*\{\s*route\s*\}\s+from\s+["']@forge\/api["'];?/, "")
    .replace(/import\s+Resolver\s+from\s+["']@forge\/resolver["'];?/, "")
    .replace(/export\s+async\s+function\s+/g, "async function ")
    .replace(/export\s+function\s+/g, "function ")
    .replace(/export\s+const\s+/g, "const ");

  const wrapper = `
    const route = (strings, ...vals) => strings.reduce((acc, s, i) => acc + s + (vals[i] ?? ""), "");
    const api = { asApp: () => ({ requestJira: __mockRequestJira }) };
    class Resolver {
      constructor() { this.defs = {}; }
      define(name, fn) { this.defs[name] = fn; }
      getDefinitions() { return this.defs; }
    }
    ${transformed}
    ({ analyze, adfText, scanTextHandler, auditJiraIssueHandler, runbookHandler, panelResolverHandler });
  `;
  return vm.runInNewContext(wrapper, { __mockRequestJira: mockRequestJira });
}

test("detects AWS keys, GitHub tokens, PEM blocks, Stripe keys, API keys, JWTs, password assignments, and CVEs while redacting secrets", () => {
  const { analyze } = loadEngine(async () => ({ ok: true, json: async () => ({}) }));
  const aws = "AKIA" + "IOSFODNN7EXAMPLE";
  const gh = "ghp_" + "a".repeat(36);
  const stripe = "sk_live_" + "1234567890abcdefghijklmno";
  const llm = "sk-proj-" + "A".repeat(36);
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
  const sample = [
    `aws=${aws}`,
    `gh=${gh}`,
    "-----BEGIN RSA PRIVATE KEY-----",
    `stripe=${stripe}`,
    `llm=${llm}`,
    `Authorization: Bearer ${jwt}`,
    `password = "SuperSecretPass99"`,
    "Tracking cve-2026-142748 and CVE-2026-142748 duplicate",
  ].join("\n");

  const res = analyze(sample);
  assert.equal(res.status, "ACTION_REQUIRED");
  assert.equal(res.highestSeverity, "P1 CRITICAL");

  const ruleIds = new Set(res.findings.map((f) => f.ruleId));
  for (const expected of ["AWS-KEY", "GH-PAT", "PEM-KEY", "STRIPE-KEY", "API-KEY", "JWT-TOKEN", "PASS-ASSIGN", "CVE"]) {
    assert.ok(ruleIds.has(expected), `Expected rule ${expected} to trigger`);
  }

  // Deduplicated CVE count should be 1
  const cves = res.findings.filter((f) => f.ruleId === "CVE");
  assert.equal(cves.length, 1);
  assert.equal(cves[0].sample, "CVE-2026-142748");

  // Raw secrets must NEVER appear unredacted in output
  const serialized = JSON.stringify(res);
  for (const rawSecret of [aws, gh, stripe, llm, jwt, "SuperSecretPass99"]) {
    assert.ok(!serialized.includes(rawSecret), `Secret leaked unredacted: ${rawSecret}`);
  }
});

test("handles null, undefined, and clean payloads safely", async () => {
  const { scanTextHandler, auditJiraIssueHandler, runbookHandler } = loadEngine(async () => ({ ok: true, json: async () => ({}) }));
  const scanNull = await scanTextHandler(null);
  assert.equal(scanNull.status, "PASS");
  assert.equal(scanNull.highestSeverity, "P4 LOW (CLEAN)");

  const badKey = await auditJiraIssueHandler({ issueKey: "not a key!" });
  assert.ok(badKey.error, "Invalid issueKey should return structured error");

  const emptyKey = await auditJiraIssueHandler(undefined);
  assert.ok(emptyKey.error, "Undefined payload should return structured error");

  const rb = await runbookHandler(null);
  assert.equal(rb.identifier, "Asset");
  assert.equal(rb.checklist.length, 3);
});

test("reports commentPosted: false and commentError when Jira comment POST fails", async () => {
  const { auditJiraIssueHandler } = loadEngine(async (url, opts) => {
    if (opts?.method === "POST") {
      return { ok: false, status: 403 };
    }
    return {
      ok: true,
      status: 200,
      json: async () => ({
        fields: {
          summary: "Hotfix CVE-2026-9999",
          description: { type: "doc", content: [{ type: "paragraph", content: [{ type: "text", text: "Key: AKIAIOSFODNN7EXAMPLE" }] }] },
        },
      }),
    };
  });

  const res = await auditJiraIssueHandler({ issueKey: "engs-30", postComment: true });
  assert.equal(res.issueKey, "ENGS-30");
  assert.equal(res.highestSeverity, "P1 CRITICAL");
  assert.equal(res.commentPosted, false);
  assert.match(res.commentError, /HTTP 403/);
});

test("no ReDoS on 100KB adversarial input", () => {
  const { analyze } = loadEngine(async () => ({ ok: true, json: async () => ({}) }));
  const adversarial = "password = \"" + "a".repeat(100000) + " Bearer eyJ" + "b".repeat(50000);
  const t0 = performance.now();
  const res = analyze(adversarial);
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 250, `Expected linear scan < 250ms, took ${elapsed.toFixed(1)}ms`);
  assert.equal(res.status, "PASS");
});
