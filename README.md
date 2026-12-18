# CipherWatch — Autonomous Rovo AI Security Sentinel & CVE Gatekeeper

**Built on Atlassian Forge (`nodejs26.x`, Runs on Atlassian verified) for Codegeist 2026.**

CipherWatch embeds an autonomous DevSecOps triage agent (**CipherWatch Security Sentinel**) and reusable **Rovo Skill** (`security-triage-playbook`) directly into Jira engineering workflows.

## Key Capabilities
- **Secret Leak Detection (`scan-text-for-secrets-and-cves`):** Scans Jira issues, PR diffs, and log snippets for AWS Access Keys, GitHub PATs, Stripe keys, OpenAI/LLM keys, PEM private keys, and JWT tokens—redacting sensitive values in every response.
- **Automated Jira Issue Auditing (`audit-jira-issue-security`):** Fetches live Jira issue fields via `@forge/api`, classifies risk from `P1 CRITICAL` to `P4 LOW`, and posts formatted remediation reports directly as Jira comments.
- **Incident Containment Runbooks (`generate-containment-runbook`):** Generates step-by-step credential rotation and CVE patching checklists.

## Judge Testing Instructions
1. Install CipherWatch onto a test Jira Cloud site using the provided Atlassian Forge Installation Link.
2. Create or open a Jira issue containing a sample secret (e.g., `AWS_KEY=AKIAIOSFODNN7EXAMPLE`) or CVE reference (e.g., `CVE-2026-21858`).
3. Open **Rovo Chat** in Jira, select **CipherWatch Security Sentinel**, and ask: `Audit Jira issue ENGS-30 for security risks and post a triage report comment.`

## Privacy Policy
CipherWatch runs 100% on Atlassian-hosted Forge compute with zero external data egress (`Runs on Atlassian` eligible). Issue text is analyzed transiently in memory and never stored outside your Jira tenant.

## Terms of Service
Provided as open-source software under the MIT License for Codegeist 2026 evaluation and developer workflow security.
