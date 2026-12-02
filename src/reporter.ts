import type { DemoComparisonResult } from './probe.js';
import type { ProbeReport, ScanReport, Severity } from './types.js';

function severityBadge(severity: Severity): string {
  return severity.toUpperCase().padEnd(8, ' ');
}

function toSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function formatScanPretty(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`burnguard v${report.version} — AI Endpoint Cost-Drain Static Audit`);
  lines.push(`Target: ${report.targetDir}`);
  lines.push(
    `Files scanned: ${report.summary.filesScanned} | AI calls detected: ${report.summary.aiEndpointsDetected} | Findings: ${report.summary.totalFindings} | Est. exposure: $${report.summary.estimatedHourlyExposureUsd.toFixed(2)}/hr`,
  );
  lines.push(
    `Severity breakdown: critical=${report.summary.bySeverity.critical} high=${report.summary.bySeverity.high} medium=${report.summary.bySeverity.medium} low=${report.summary.bySeverity.low}`,
  );
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('PASS: No AI endpoint cost-drain vulnerabilities found.');
    return lines.join('\n');
  }

  for (const f of report.findings) {
    lines.push(
      `[${severityBadge(f.severity).trim()}] ${f.ruleId} ${f.file}:${f.line}:${f.column} — ${f.title} (~$${f.estimatedHourlyExposureUsd.toFixed(2)}/hr exposure)`,
    );
    lines.push(`  Code: ${f.snippet}`);
    lines.push(`  Why : ${f.message}`);
    lines.push(`  Fix : ${f.remediation}`);
    lines.push('');
  }

  lines.push(
    report.summary.passed
      ? `RESULT: PASSED (fail-on=${report.summary.failOn})`
      : `RESULT: FAILED (findings at or above '${report.summary.failOn}')`,
  );
  return lines.join('\n');
}

export function formatScanMarkdown(report: ScanReport): string {
  const lines: string[] = [];
  lines.push('## BurnGuard AI Endpoint Cost-Drain Audit');
  lines.push('');
  lines.push(
    `- **Files scanned:** ${report.summary.filesScanned} | **AI endpoints:** ${report.summary.aiEndpointsDetected} | **Findings:** ${report.summary.totalFindings}`,
  );
  lines.push(
    `- **Estimated unmitigated exposure:** $${report.summary.estimatedHourlyExposureUsd.toFixed(2)}/hr`,
  );
  lines.push(`- **Gate status:** ${report.summary.passed ? 'PASSED' : 'FAILED'} (fail-on: \`${report.summary.failOn}\`)`);
  lines.push('');

  if (report.findings.length > 0) {
    lines.push('| Severity | Rule | Location | Finding | Est. $/hr |');
    lines.push('| --- | --- | --- | --- | ---: |');
    for (const f of report.findings) {
      lines.push(
        `| ${f.severity.toUpperCase()} | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${f.title} | $${f.estimatedHourlyExposureUsd.toFixed(2)} |`,
      );
    }
  } else {
    lines.push('No cost-drain findings detected.');
  }

  return lines.join('\n');
}

export function formatScanSarif(report: ScanReport): string {
  const ruleMap = new Map<string, { id: string; name: string; shortDescription: { text: string } }>();
  for (const f of report.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.category,
        shortDescription: { text: f.title },
      });
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'burnguard',
            version: report.version,
            rules: [...ruleMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: toSarifLevel(f.severity),
          message: { text: `${f.message} Remediation: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: f.line,
                  startColumn: f.column,
                },
              },
            },
          ],
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function formatProbePretty(report: ProbeReport): string {
  const lines: string[] = [];
  lines.push(`burnguard probe — Target: ${report.targetUrl}`);
  lines.push(
    `Verdict: ${report.verdict} | Requests: ${report.totalRequests} | Blocked: ${report.totalBlocked} | Exposure: $${report.observedExposureUsd.toFixed(4)} vs Unmitigated $${report.unmitigated10ReqDrainUsd.toFixed(4)} (${report.savingsPercent}% mitigated)`,
  );
  lines.push('');

  for (const s of report.scenarios) {
    const tag = s.protected ? 'GUARDED ' : 'EXPOSED ';
    lines.push(
      `[${tag}] ${s.name} — sent=${s.requestsSent} allowed=${s.requestsAllowed} blocked=${s.requestsBlocked} clamped=${s.clampedResponses} ($${s.actualCappedUsd.toFixed(4)} vs $${s.worstCaseExposureUsd.toFixed(4)})`,
    );
    lines.push(`  Statuses: [${s.statuses.join(', ')}]`);
    lines.push(`  Detail  : ${s.evidence}`);
  }

  return lines.join('\n');
}

export function formatDemoPretty(demo: DemoComparisonResult): string {
  const lines: string[] = [];
  lines.push('=== BurnGuard 10-Request Budget-Drain Attack Demo (100% Local) ===');
  lines.push('');
  lines.push('1) VULNERABLE RPM-ONLY ENDPOINT (60 req/min limit, no token/cost/model guard):');
  lines.push(
    `   Verdict: ${demo.vulnerableReport.verdict} | Blocked: ${demo.vulnerableReport.totalBlocked}/${demo.vulnerableReport.totalRequests} | Upstream hits: ${demo.upstreamCallsFromVulnerable} | Exposure: $${demo.vulnerableReport.observedExposureUsd.toFixed(4)}`,
  );
  lines.push('');
  lines.push('2) BURNGUARD-PROTECTED PROXY (RPM + TPM + max_tokens clamp + allowlist + loop + SSE abort):');
  lines.push(
    `   Verdict: ${demo.protectedReport.verdict} | Blocked: ${demo.protectedReport.totalBlocked}/${demo.protectedReport.totalRequests} | Upstream hits: ${demo.upstreamCallsFromProtected} | Exposure: $${demo.protectedReport.observedExposureUsd.toFixed(4)} (${demo.protectedReport.savingsPercent}% mitigated)`,
  );
  lines.push('');
  lines.push('--- Protected Endpoint Scenario Breakdown ---');
  lines.push(formatProbePretty(demo.protectedReport));
  return lines.join('\n');
}
