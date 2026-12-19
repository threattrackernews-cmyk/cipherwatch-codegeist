# CipherWatch — Autonomous Rovo AI Security Sentinel, Issue Gatekeeper & MCP Server

**Built on Atlassian Forge (`nodejs26.x`, `Runs on Atlassian` zero-egress verified) for Atlassian Codegeist 2026.**

CipherWatch stops credential leaks and unpatched CVE references inside Jira tickets and developer workflows **100% natively on Atlassian-hosted Forge compute** — zero external API calls, zero egress permissions, and automatic secret redaction on every scan.

---

## Architecture (`Runs on Atlassian` Compliant)

```text
Jira Issue View (UI Kit) ──► panel-resolver-fn ──┐
Rovo Chat Agent          ──► rovo:skill + actions ├──► src/security-engine.js ──► Jira REST API v3
External AI IDE via MCP  ──► rovo:mcp (3 tools)  ──┘     (100% Forge Compute,      (summary/description
                                                          Zero External Egress)      + triage comments)
```

## Modules Included
- **Native Jira Issue Panel (`jira:issuePanel`):** Automatically scans each opened Jira issue, renders live `P1 CRITICAL` / `P2 HIGH` / `P4 LOW (CLEAN)` badges with redacted secret previews, handles permission/API errors cleanly, and posts formatted remediation reports to comments in 1 click.
- **Rovo AI Agent & Reusable Skill (`rovo:agent` + `rovo:skill`):** Autonomous DevSecOps triage agent (`CipherWatch Security Sentinel`) guided by `skills/security-triage-playbook/SKILL.md`.
- **Atlassian MCP Server (`rovo:mcp` + `skill.md`):** Exposes `scan-text-for-secrets-and-cves`, `audit-jira-issue-security`, and `generate-containment-runbook` via Atlassian's Model Context Protocol server for external coding agents.

## Built-In Detection Matrix (All Redacted Automatically)
| Rule ID | Detection Target | Severity |
| :--- | :--- | :---: |
| `AWS-KEY` | AWS IAM Access Keys (`AKIA...`) | `P1 CRITICAL` |
| `GH-PAT` | GitHub Classic & Fine-Grained PATs (`ghp_...`, `github_pat_...`) | `P1 CRITICAL` |
| `PEM-KEY` | RSA / EC / OpenSSH Private Key Headers | `P1 CRITICAL` |
| `STRIPE-KEY` | Stripe Live Secret Keys (`sk_live_...`) | `P1 CRITICAL` |
| `API-KEY` | LLM / Cloud Secret Keys (`sk-...`, `sk-proj-...`) | `P1 CRITICAL` |
| `JWT-TOKEN` | Hardcoded `Bearer eyJ...` JWT Tokens | `P2 HIGH` |
| `PASS-ASSIGN` | Hardcoded `password` / `secret` / `api_key` / `token` Assignments | `P2 HIGH` |
| `CVE` | Deduplicated `CVE-YYYY-NNNN` Vulnerability References | `P2 HIGH` |

---

## 2-Minute Judge Testing Guide
1. **Test Native Issue Panel:** Create or open any Jira issue containing a dummy test snippet such as:
   ```text
   Hotfix note: temporary key AKIAIOSFODNN7EXAMPLE for CVE-2026-142748
   ```
   Open the **CipherWatch Security Gatekeeper** panel -> verify `P1 CRITICAL` risk banner with redacted preview (`AKIA...MPLE`) -> click **Post Security Triage Report to Comments**.
2. **Test Rovo Agent:** Open Rovo Chat -> select **CipherWatch Security Sentinel** -> run:
   - *"Audit Jira issue `<YOUR-ISSUE-KEY>` for security risks and post a triage report comment"*
   - *"Generate a credential rotation runbook for an exposed AWS Access Key"*
3. **Verify Locally (CLI):**
   ```bash
   npm test
   forge lint
   ```

## Privacy & Terms
CipherWatch runs 100% on Atlassian-hosted Forge compute with **zero external data egress** (`permissions.external` is intentionally absent from `manifest.yml`, qualifying for `Runs on Atlassian`). Provided under the MIT License for Codegeist 2026.
