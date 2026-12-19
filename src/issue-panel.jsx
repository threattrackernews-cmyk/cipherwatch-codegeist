import React, { useEffect, useState } from "react";
import ForgeReconciler, {
  Text, Strong, Badge, Button, Stack, Box, SectionMessage, useProductContext
} from "@forge/react";
import { invoke } from "@forge/bridge";

const App = () => {
  const context = useProductContext();
  const issueKey = context?.extension?.issue?.key;
  const [report, setReport] = useState(null);
  const [busy, setBusy] = useState(false);

  const runAudit = async (postComment = false) => {
    if (!issueKey) return;
    setBusy(true);
    try {
      const res = await invoke("auditPanelAction", { issueKey, postComment });
      setReport(res || { error: "Empty response from CipherWatch resolver." });
    } catch (err) {
      setReport({ error: err?.message || "Failed to run CipherWatch security audit." });
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (issueKey) runAudit(false);
  }, [issueKey]);

  if (!report) return <Text>Scanning {issueKey || "issue"} with CipherWatch...</Text>;

  if (report.error) {
    return (
      <Stack space="space.150">
        <SectionMessage appearance="error" title="CipherWatch Audit Error">
          <Text>{report.error}</Text>
        </SectionMessage>
        <Button appearance="primary" isDisabled={busy} onClick={() => runAudit(false)}>
          {busy ? "Retrying Scan..." : "Retry Security Scan"}
        </Button>
      </Stack>
    );
  }

  const tone = report.highestSeverity === "P1 CRITICAL" ? "error"
    : report.highestSeverity === "P2 HIGH" ? "warning" : "success";

  return (
    <Stack space="space.150">
      <SectionMessage appearance={tone} title={`Risk Level: ${report.highestSeverity}`}>
        <Text>
          Detected <Strong>{report.findingCount}</Strong> security finding(s) in <Strong>{issueKey}</Strong>.
          {report.commentPosted ? " Triage report posted to issue comments." : ""}
        </Text>
      </SectionMessage>
      {report.commentError ? (
        <SectionMessage appearance="warning" title="Comment Not Posted">
          <Text>{report.commentError}</Text>
        </SectionMessage>
      ) : null}
      {report.findings?.map((f, idx) => (
        <Box key={idx}>
          <Text>
            <Badge appearance={f.severity === "P1 CRITICAL" ? "removed" : "important"}>{f.severity}</Badge>{" "}
            <Strong>{f.label}</Strong> ({f.sample}) — {f.action}
          </Text>
        </Box>
      ))}
      <Button appearance="primary" isDisabled={busy} onClick={() => runAudit(true)}>
        {busy ? "Posting Triage Report..." : "Post Security Triage Report to Comments"}
      </Button>
    </Stack>
  );
};

ForgeReconciler.render(<App />);
