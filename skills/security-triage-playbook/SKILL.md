---
name: security-triage-playbook
description: Scan Jira issues, pull request diffs, or pasted snippets for leaked API keys, credentials, CVEs, and suspicious IOCs, then post remediation runbooks.
allowed-tools: scan-text-for-secrets-and-cves audit-jira-issue-security generate-containment-runbook
---
# CipherWatch Security Triage Playbook
1. If a Jira issue key (e.g. `PROJ-1`) is provided, call `audit-jira-issue-security`.
2. If raw text, code, or a PR diff is provided, call `scan-text-for-secrets-and-cves` and never echo unredacted secrets.
3. Call `generate-containment-runbook` for any `P1 CRITICAL` or `P2 HIGH` finding.
