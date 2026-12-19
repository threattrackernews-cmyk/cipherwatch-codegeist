import api, { route } from "@forge/api";

const RULES = [
  { id: "AWS-KEY", label: "AWS Access Key", sev: "P1 CRITICAL", re: /\b(AKIA[0-9A-Z]{16})\b/g },
  { id: "GH-PAT", label: "GitHub Token", sev: "P1 CRITICAL", re: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/g },
  { id: "PEM-KEY", label: "Private Key Block", sev: "P1 CRITICAL", re: /(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/g },
  { id: "STRIPE-KEY", label: "Stripe Secret Key", sev: "P1 CRITICAL", re: /\b(sk_live_[0-9a-zA-Z]{24,})\b/g },
  { id: "API-KEY", label: "LLM / API Secret Key", sev: "P1 CRITICAL", re: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b/g },
  { id: "JWT-TOKEN", label: "Hardcoded Bearer JWT", sev: "P2 HIGH", re: /Bearer\s+(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g },
  { id: "PASS-ASSIGN", label: "Hardcoded Secret Assignment", sev: "P2 HIGH", re: /(?:password|passwd|secret|api_key|token)\s*[:=]\s*["']([^"'\s]{8,})["']/gi },
];

const ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]+-\d+$/;

const redact = (v) => (!v || v.length <= 8 ? "********" : `${v.slice(0, 4)}...${v.slice(-4)}`);

export function analyze(text) {
  const input = String(text || "");
  const findings = [];
  for (const r of RULES) {
    let m; r.re.lastIndex = 0;
    while ((m = r.re.exec(input)) !== null) {
      findings.push({ type: "SECRET_EXPOSURE", ruleId: r.id, label: r.label, severity: r.sev, sample: redact(m[1] || m[0]), action: `Revoke and rotate ${r.label} immediately.` });
    }
  }
  for (const cve of [...new Set((input.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || []).map((c) => c.toUpperCase()))]) {
    findings.push({ type: "VULNERABILITY_REF", ruleId: "CVE", label: `Vulnerability ${cve}`, severity: "P2 HIGH", sample: cve, action: `Patch package affected by ${cve} before release.` });
  }
  const highestSeverity = findings.some((f) => f.severity === "P1 CRITICAL") ? "P1 CRITICAL" : findings.length ? "P2 HIGH" : "P4 LOW (CLEAN)";
  return { status: findings.length ? "ACTION_REQUIRED" : "PASS", highestSeverity, findingCount: findings.length, findings };
}

export const adfText = (n) => !n ? "" : typeof n === "string" ? n : Array.isArray(n) ? n.map(adfText).join(" ") : (n.text ? n.text + " " : "") + adfText(n.content);

export async function scanTextHandler(payload = {}) {
  const safe = payload && typeof payload === "object" ? payload : {};
  return analyze(safe.content || "");
}

export async function auditJiraIssueHandler(payload = {}) {
  const safe = payload && typeof payload === "object" ? payload : {};
  const key = String(safe.issueKey || "").trim().toUpperCase();
  if (!ISSUE_KEY_RE.test(key)) {
    return { error: "Invalid or missing Jira issue key (expected format e.g. ENGS-30)." };
  }
  try {
    const res = await api.asApp().requestJira(route`/rest/api/3/issue/${key}?fields=summary,description`);
    if (!res.ok) return { error: `Jira HTTP ${res.status} for ${key}` };
    const issue = await res.json();
    const scan = analyze(`${issue.fields?.summary || ""}\n${adfText(issue.fields?.description)}`);
    let commentPosted = false;
    let commentError = null;
    if (safe.postComment) {
      const lines = [`CipherWatch Gatekeeper: ${scan.highestSeverity} (${scan.findingCount} finding(s))`, ...scan.findings.map((f, i) => `${i + 1}. [${f.severity}] ${f.label} (${f.sample}) - ${f.action}`)];
      if (!scan.findings.length) lines.push("No leaked secrets or CVEs detected.");
      const commentRes = await api.asApp().requestJira(route`/rest/api/3/issue/${key}/comment`, {
        method: "POST", headers: { "Accept": "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({ body: { type: "doc", version: 1, content: lines.map((t) => ({ type: "paragraph", content: [{ type: "text", text: t }] })) } })
      });
      commentPosted = Boolean(commentRes && commentRes.ok);
      if (!commentPosted) {
        commentError = `Failed to post Jira comment (HTTP ${commentRes ? commentRes.status : "unknown"}).`;
      }
    }
    const result = { issueKey: key, commentPosted, ...scan };
    if (commentError) result.commentError = commentError;
    return result;
  } catch (err) {
    return { error: `Jira API error for ${key}: ${err?.message || String(err)}` };
  }
}

export async function runbookHandler(payload = {}) {
  const safe = payload && typeof payload === "object" ? payload : {};
  const id = String(safe.identifier || "Asset").trim() || "Asset";
  return { identifier: id, checklist: [`1. Revoke/patch ${id} immediately.`, "2. Audit access logs during exposure window.", "3. Rotate downstream secrets & verify clean CipherWatch re-scan."] };
}

import Resolver from "@forge/resolver";
const resolver = new Resolver();
resolver.define("auditPanelAction", async ({ payload }) => {
  return await auditJiraIssueHandler(payload || {});
});
export const panelResolverHandler = resolver.getDefinitions();
