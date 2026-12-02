#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_POLICY, loadPolicyFile, writeDefaultPolicyFile } from './policy.js';
import {
  calculateCostMicroUsd,
  DEFAULT_MODELS,
  microUsdToUsd,
  resolveModelSpec,
} from './pricing.js';
import { runBudgetProbe, runSideBySideDemo } from './probe.js';
import { startBurnGuardProxy } from './proxy.js';
import {
  formatDemoPretty,
  formatProbePretty,
  formatScanMarkdown,
  formatScanPretty,
  formatScanSarif,
} from './reporter.js';
import { scanTarget } from './scanner.js';
import type { BudgetPolicy, Severity } from './types.js';

const VERSION = '0.1.0';

function printHelp(): void {
  console.log(`burnguard v${VERSION} — AI Endpoint Cost-Drain Auditor, Probe & Token-Aware Proxy

Usage:
  burnguard scan [dir] [--format pretty|json|markdown|sarif] [--fail-on critical|high|medium|low|none] [--out <file>]
  burnguard probe <url> [--model <id>] [--max-allowed-tokens <n>] [--format pretty|json] [--fail-on-vulnerable]
  burnguard proxy --upstream <url> [--port <n>] [--policy <file>] [--rpm <n>] [--tpm <n>] [--daily-usd <n>] [--allowed-models <list>]
  burnguard demo [--format pretty|json]
  burnguard init [--dir <path>] [--out .burnguard.json]
  burnguard check [dir] [--policy .burnguard.json] [--fail-on critical|high|medium|low|none]
  burnguard pricing [model] [--input-tokens <n>] [--output-tokens <n>]
`);
}

function getFlag(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function hasFlag(args: string[], name: string): boolean {
  return args.includes(name);
}

function writeOutput(text: string, outPath?: string): void {
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, text + '\n', 'utf8');
  }
  console.log(text);
}

export async function runCli(argv: string[]): Promise<number> {
  if (argv.length === 0 || argv[0] === '--help' || argv[0] === '-h') {
    printHelp();
    return 0;
  }
  if (argv[0] === '--version' || argv[0] === '-v') {
    console.log(VERSION);
    return 0;
  }

  const command = argv[0];
  const rest = argv.slice(1);

  switch (command) {
    case 'scan':
    case 'check': {
      const target = rest.find((a) => !a.startsWith('-')) ?? '.';
      const format = (getFlag(rest, '--format') ?? 'pretty').toLowerCase();
      const failOn = (getFlag(rest, '--fail-on') ?? 'high').toLowerCase() as Severity | 'none';
      const outPath = getFlag(rest, '--out');
      const policyPath = getFlag(rest, '--policy');
      if (policyPath) {
        loadPolicyFile(policyPath);
      }

      const report = scanTarget(target, { failOn, version: VERSION });
      let rendered: string;
      if (format === 'json') rendered = JSON.stringify(report, null, 2);
      else if (format === 'markdown' || format === 'md') rendered = formatScanMarkdown(report);
      else if (format === 'sarif') rendered = formatScanSarif(report);
      else rendered = formatScanPretty(report);

      writeOutput(rendered, outPath);
      return report.summary.passed ? 0 : 1;
    }

    case 'init': {
      const dir = getFlag(rest, '--dir') ?? '.';
      const out = getFlag(rest, '--out') ?? path.join(dir, '.burnguard.json');
      const written = writeDefaultPolicyFile(out);
      console.log(`Created BurnGuard policy file at ${written}`);
      return 0;
    }

    case 'pricing': {
      const modelArg = rest.find((a) => !a.startsWith('-'));
      const inTok = Number(getFlag(rest, '--input-tokens') ?? '4000');
      const outTok = Number(getFlag(rest, '--output-tokens') ?? '2048');
      if (modelArg) {
        const spec = resolveModelSpec(modelArg);
        const micro = calculateCostMicroUsd(spec.id, inTok, outTok);
        const payload = {
          model: spec.id,
          provider: spec.provider,
          tier: spec.tier,
          inputUsdPer1M: spec.inputUsdPer1M,
          outputUsdPer1M: spec.outputUsdPer1M,
          sampleTokens: { input: inTok, output: outTok },
          sampleCostUsd: microUsdToUsd(micro),
          tenRequestBurstUsd: Number((microUsdToUsd(micro) * 10).toFixed(6)),
        };
        console.log(JSON.stringify(payload, null, 2));
        return 0;
      }

      console.log('Model                   Provider   Input $/1M   Output $/1M   Max Context');
      for (const m of DEFAULT_MODELS) {
        console.log(
          `${m.id.padEnd(23)} ${m.provider.padEnd(10)} $${String(m.inputUsdPer1M).padEnd(11)} $${String(m.outputUsdPer1M).padEnd(12)} ${m.maxContextTokens}`,
        );
      }
      return 0;
    }

    case 'probe': {
      const targetUrl = rest.find((a) => !a.startsWith('-'));
      if (!targetUrl) {
        console.error('Error: probe requires <url>, e.g. burnguard probe http://127.0.0.1:8787/v1/chat/completions');
        return 2;
      }
      const model = getFlag(rest, '--model') ?? DEFAULT_POLICY.defaultModel;
      const maxAllowedTokens = Number(getFlag(rest, '--max-allowed-tokens') ?? '2048');
      const format = (getFlag(rest, '--format') ?? 'pretty').toLowerCase();
      const outPath = getFlag(rest, '--out');
      const failOnVuln = hasFlag(rest, '--fail-on-vulnerable');

      const headers: Record<string, string> = {};
      for (let i = 0; i < rest.length; i++) {
        if (rest[i] === '--header' && rest[i + 1]) {
          const raw = rest[++i];
          const sep = raw.indexOf(':');
          if (sep > 0) {
            headers[raw.slice(0, sep).trim()] = raw.slice(sep + 1).trim();
          }
        }
      }

      const report = await runBudgetProbe({
        targetUrl,
        model,
        maxAllowedTokens,
        headers,
      });
      const rendered =
        format === 'json' ? JSON.stringify(report, null, 2) : formatProbePretty(report);
      writeOutput(rendered, outPath);
      if (failOnVuln && report.verdict !== 'PROTECTED') {
        return 1;
      }
      return 0;
    }

    case 'demo': {
      const format = (getFlag(rest, '--format') ?? 'pretty').toLowerCase();
      const outPath = getFlag(rest, '--out');
      const demo = await runSideBySideDemo();
      const rendered =
        format === 'json' ? JSON.stringify(demo, null, 2) : formatDemoPretty(demo);
      writeOutput(rendered, outPath);
      return demo.protectedReport.verdict === 'PROTECTED' ? 0 : 1;
    }

    case 'proxy': {
      const upstreamUrl = getFlag(rest, '--upstream');
      if (!upstreamUrl) {
        console.error('Error: proxy requires --upstream <url>');
        return 2;
      }
      const port = Number(getFlag(rest, '--port') ?? '8787');
      const policyPath = getFlag(rest, '--policy');
      const policy: Partial<BudgetPolicy> = policyPath ? loadPolicyFile(policyPath) : {};

      const rpm = getFlag(rest, '--rpm');
      const tpm = getFlag(rest, '--tpm');
      const dailyUsd = getFlag(rest, '--daily-usd');
      const allowedModels = getFlag(rest, '--allowed-models');
      if (rpm) policy.tenantRequestsPerMinute = Number(rpm);
      if (tpm) policy.tenantTokensPerMinute = Number(tpm);
      if (dailyUsd) policy.tenantDailyUsdCap = Number(dailyUsd);
      if (allowedModels) {
        policy.allowedModels = allowedModels
          .split(',')
          .map((m) => m.trim())
          .filter(Boolean);
      }

      const running = await startBurnGuardProxy({
        upstreamUrl,
        port,
        policy,
      });
      console.log(`BurnGuard proxy listening on ${running.url} -> ${upstreamUrl}`);
      console.log(`Metrics: ${running.url}/__burnguard/metrics`);

      await new Promise<void>((resolve) => {
        const stop = (): void => {
          void running.close().then(() => resolve());
        };
        process.once('SIGINT', stop);
        process.once('SIGTERM', stop);
      });
      return 0;
    }

    default:
      console.error(`Unknown command: ${command}`);
      printHelp();
      return 2;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      console.error('burnguard error:', (err as Error).message || err);
      process.exitCode = 1;
    });
}
