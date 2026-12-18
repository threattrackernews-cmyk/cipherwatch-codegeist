# CipherWatch — Autonomous Rovo AI Security Sentinel, Issue Gatekeeper & MCP Server

**Built on Atlassian Forge (`nodejs26.x`, Runs on Atlassian verified) for Codegeist 2026.**

## Modules Included
- **Native Jira Issue Panel (`jira:issuePanel`):** Displays live `P1 CRITICAL` to `P4 LOW` risk badges, redacted secret previews, CVE alerts, and a 1-click button to post security triage reports directly inside Jira issues.
- **Rovo AI Agent & Skill (`rovo:agent` + `rovo:skill`):** Autonomous DevSecOps triage agent (`CipherWatch Security Sentinel`) powered by `security-triage-playbook`.
- **Atlassian MCP Server (`rovo:mcp` + `skill.md`):** Exposes secret-leak scanning, Jira issue auditing, and containment runbook tools via Atlassian's MCP server for external coding agents.

## Privacy & Terms
CipherWatch runs 100% on Atlassian-hosted Forge compute with zero external data egress (`Runs on Atlassian` eligible). Provided under the MIT License for Codegeist 2026.
