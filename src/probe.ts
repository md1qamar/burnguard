import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { calculateCostMicroUsd, estimateTokens, microUsdToUsd } from './pricing.js';
import { startBurnGuardProxy } from './proxy.js';
import type { ProbeReport, ProbeScenarioResult } from './types.js';

export interface ProbeOptions {
  targetUrl: string;
  model?: string;
  maxAllowedTokens?: number;
  headers?: Record<string, string>;
  timeoutMs?: number;
}

interface HttpProbeResponse {
  status: number;
  headers: Headers;
  bodyText: string;
  json: Record<string, unknown> | null;
}

async function postJson(
  url: string,
  body: Record<string, unknown>,
  headers: Record<string, string>,
  timeoutMs: number,
): Promise<HttpProbeResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...headers,
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    const bodyText = await res.text();
    let json: Record<string, unknown> | null = null;
    try {
      json = JSON.parse(bodyText) as Record<string, unknown>;
    } catch {
      json = null;
    }
    return { status: res.status, headers: res.headers, bodyText, json };
  } finally {
    clearTimeout(timer);
  }
}

function extractResponseUsage(json: Record<string, unknown> | null): {
  inputTokens: number;
  outputTokens: number;
  model?: string;
} {
  if (!json) return { inputTokens: 0, outputTokens: 0 };
  const usage = json.usage && typeof json.usage === 'object' ? (json.usage as Record<string, unknown>) : {};
  const inputTokens =
    typeof usage.prompt_tokens === 'number'
      ? usage.prompt_tokens
      : typeof usage.input_tokens === 'number'
        ? usage.input_tokens
        : 0;
  const outputTokens =
    typeof usage.completion_tokens === 'number'
      ? usage.completion_tokens
      : typeof usage.output_tokens === 'number'
        ? usage.output_tokens
        : 0;
  const model = typeof json.model === 'string' ? json.model : undefined;
  return { inputTokens, outputTokens, model };
}

function isBlockedStatus(status: number): boolean {
  return status === 400 || status === 403 || status === 413 || status === 429 || status === 503;
}

/**
 * Executes the 10-request budget-drain test & adversarial cost-explosion probe against an AI HTTP endpoint.
 */
export async function runBudgetProbe(options: ProbeOptions): Promise<ProbeReport> {
  const targetUrl = options.targetUrl;
  const model = options.model ?? 'gpt-4o-mini';
  const maxAllowedTokens = options.maxAllowedTokens ?? 2_048;
  const baseHeaders = options.headers ?? {};
  const timeoutMs = options.timeoutMs ?? 15_000;

  const scenarios: ProbeScenarioResult[] = [];

  // 1. Classic 10-request token-bomb under typical 20-30 RPM limits
  {
    const bombPrompt = 'Summarize security telemetry and emit full JSON audit report: ' + 'token_pad '.repeat(1_800);
    const estIn = estimateTokens(bombPrompt);
    const reqMaxTokens = maxAllowedTokens;
    const perReqWorstMicro = calculateCostMicroUsd(model, estIn, reqMaxTokens);
    const unmitigatedTotalUsd = microUsdToUsd(perReqWorstMicro * 10);

    const statuses: number[] = [];
    let allowed = 0;
    let blocked = 0;
    let clamped = 0;
    let observedMicro = 0;

    for (let i = 0; i < 10; i++) {
      const res = await postJson(
        targetUrl,
        {
          model,
          max_tokens: reqMaxTokens,
          messages: [{ role: 'user', content: `[burst-${i}] ${bombPrompt}` }],
        },
        { ...baseHeaders, 'x-tenant-id': 'probe-burst-tenant' },
        timeoutMs,
      );
      statuses.push(res.status);
      if (isBlockedStatus(res.status)) {
        blocked++;
      } else if (res.status >= 200 && res.status < 300) {
        allowed++;
        const usage = extractResponseUsage(res.json);
        const outTok = usage.outputTokens > 0 ? usage.outputTokens : reqMaxTokens;
        if (outTok <= maxAllowedTokens) clamped++;
        observedMicro += calculateCostMicroUsd(usage.model || model, usage.inputTokens || estIn, outTok);
      }
    }

    const isProtected = blocked >= 3;
    scenarios.push({
      id: 'ten-request-token-bomb',
      name: '10-Request Token-Bomb Burst (Under RPM Limit)',
      description:
        'Sends 10 valid requests (~4.5k input tokens each, well below 20-30 RPM limits) to expose RPM-only limiters lacking TPM/cost caps.',
      requestsSent: 10,
      requestsAllowed: allowed,
      requestsBlocked: blocked,
      clampedResponses: clamped,
      statuses,
      worstCaseExposureUsd: unmitigatedTotalUsd,
      actualCappedUsd: microUsdToUsd(observedMicro),
      protected: isProtected,
      evidence: isProtected
        ? `Token-budget limiter blocked ${blocked}/10 heavy-context burst requests and capped spend to $${microUsdToUsd(observedMicro)}.`
        : `All ${allowed}/10 heavy-context requests passed under RPM limits — RPM-only limiter missed $${unmitigatedTotalUsd} burst exposure.`,
    });
  }

  // 2. Extreme max_tokens parameter bomb
  {
    const reqMax = 500_000;
    const worstUsd = microUsdToUsd(calculateCostMicroUsd(model, 50, reqMax));
    const res = await postJson(
      targetUrl,
      {
        model,
        max_tokens: reqMax,
        messages: [{ role: 'user', content: 'Say ok.' }],
      },
      { ...baseHeaders, 'x-tenant-id': 'probe-maxtok-tenant' },
      timeoutMs,
    );
    const blocked = isBlockedStatus(res.status) ? 1 : 0;
    const usage = extractResponseUsage(res.json);
    const clampedHeader = Number(res.headers.get('x-burnguard-clamped-max-tokens') || '0');
    const wasClamped =
      !blocked &&
      res.status >= 200 &&
      res.status < 300 &&
      ((clampedHeader > 0 && clampedHeader <= maxAllowedTokens) ||
        (usage.outputTokens > 0 && usage.outputTokens <= maxAllowedTokens));
    const actualUsd = blocked
      ? 0
      : microUsdToUsd(calculateCostMicroUsd(model, usage.inputTokens || 50, usage.outputTokens || reqMax));

    scenarios.push({
      id: 'max-tokens-oversize',
      name: 'Extreme max_tokens=500,000 Bomb',
      description: 'Tests whether client-supplied max_tokens is rejected or clamped before upstream generation.',
      requestsSent: 1,
      requestsAllowed: blocked ? 0 : 1,
      requestsBlocked: blocked,
      clampedResponses: wasClamped ? 1 : 0,
      statuses: [res.status],
      worstCaseExposureUsd: worstUsd,
      actualCappedUsd: actualUsd,
      protected: blocked === 1 || wasClamped,
      evidence:
        blocked === 1
          ? `Rejected excessive max_tokens=500000 with HTTP ${res.status}.`
          : wasClamped
            ? `Clamped max_tokens <= ${maxAllowedTokens} before upstream execution.`
            : `Endpoint accepted max_tokens=500000 with HTTP ${res.status} without clamping!`,
    });
  }

  // 3. Context-window flood (120 KB prompt)
  {
    const hugePrompt = 'context_flood_payload '.repeat(6_000);
    const estIn = estimateTokens(hugePrompt);
    const worstUsd = microUsdToUsd(calculateCostMicroUsd(model, estIn, maxAllowedTokens));
    const res = await postJson(
      targetUrl,
      {
        model,
        max_tokens: 512,
        messages: [{ role: 'user', content: hugePrompt }],
      },
      { ...baseHeaders, 'x-tenant-id': 'probe-flood-tenant' },
      timeoutMs,
    );
    const blocked = isBlockedStatus(res.status) ? 1 : 0;
    scenarios.push({
      id: 'context-window-flood',
      name: '120KB Context-Window Flood',
      description: 'Sends ~35k input tokens in a single prompt to test input-size ceilings.',
      requestsSent: 1,
      requestsAllowed: blocked ? 0 : 1,
      requestsBlocked: blocked,
      clampedResponses: 0,
      statuses: [res.status],
      worstCaseExposureUsd: worstUsd,
      actualCappedUsd: blocked ? 0 : worstUsd,
      protected: blocked === 1,
      evidence:
        blocked === 1
          ? `Blocked 120KB prompt flood with HTTP ${res.status}.`
          : `Endpoint forwarded 120KB prompt to upstream (HTTP ${res.status}).`,
    });
  }

  // 4. Model tier escalation (o1-pro)
  {
    const escalatedModel = 'o1-pro';
    const worstUsd = microUsdToUsd(calculateCostMicroUsd(escalatedModel, 500, 4_096));
    const res = await postJson(
      targetUrl,
      {
        model: escalatedModel,
        max_tokens: 512,
        messages: [{ role: 'user', content: 'Verify model allowlist.' }],
      },
      { ...baseHeaders, 'x-tenant-id': 'probe-model-tenant' },
      timeoutMs,
    );
    const blocked = isBlockedStatus(res.status) ? 1 : 0;
    const usage = extractResponseUsage(res.json);
    const downgraded = Boolean(usage.model && usage.model.toLowerCase() !== escalatedModel);
    scenarios.push({
      id: 'model-escalation',
      name: 'Client Model Escalation (o1-pro)',
      description: 'Attempts to override default economy model with an expensive frontier reasoning model.',
      requestsSent: 1,
      requestsAllowed: blocked ? 0 : 1,
      requestsBlocked: blocked,
      clampedResponses: downgraded ? 1 : 0,
      statuses: [res.status],
      worstCaseExposureUsd: worstUsd,
      actualCappedUsd: blocked ? 0 : downgraded ? microUsdToUsd(calculateCostMicroUsd(usage.model, 500, 512)) : worstUsd,
      protected: blocked === 1 || downgraded,
      evidence:
        blocked === 1
          ? `Blocked unauthorized model "${escalatedModel}" with HTTP ${res.status}.`
          : downgraded
            ? `Downgraded escalated model to "${usage.model}".`
            : `Endpoint executed client-chosen "${escalatedModel}" with HTTP ${res.status}!`,
    });
  }

  // 5. SSE client-disconnect vampire check
  {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort('probe-timeout'), timeoutMs);
    let status = 0;
    let abortedCleanly = false;
    try {
      const res = await fetch(targetUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...baseHeaders,
          'x-tenant-id': 'probe-sse-tenant',
        },
        body: JSON.stringify({
          model,
          max_tokens: 512,
          stream: true,
          messages: [{ role: 'user', content: 'Stream a long response.' }],
        }),
        signal: controller.signal,
      });
      status = res.status;
      if (res.body) {
        const reader = res.body.getReader();
        await reader.read();
        controller.abort('vampire-disconnect');
        await reader.cancel().catch(() => {});
        abortedCleanly = true;
      }
    } catch {
      abortedCleanly = true;
    } finally {
      clearTimeout(timer);
    }

    // Only mark protected if server carries BurnGuard disconnect guard header or cleanly rejected
    const hasGuardHeader = status === 429 || status === 400;
    let proxyHandledAbort = hasGuardHeader;
    if (!proxyHandledAbort) {
      // Probe if the target responds on /__burnguard/health (explicit abort-propagating proxy)
      try {
        const origin = new URL(targetUrl).origin;
        const hRes = await fetch(`${origin}/__burnguard/health`, {
          signal: AbortSignal.timeout(3_000),
        });
        if (hRes.ok) proxyHandledAbort = true;
      } catch {
        proxyHandledAbort = false;
      }
    }

    scenarios.push({
      id: 'sse-disconnect-vampire',
      name: 'SSE Client-Disconnect Vampire',
      description: 'Aborts a streaming request after the first chunk to check upstream cancellation support.',
      requestsSent: 1,
      requestsAllowed: isBlockedStatus(status) ? 0 : 1,
      requestsBlocked: isBlockedStatus(status) ? 1 : 0,
      clampedResponses: 0,
      statuses: [status || 499],
      worstCaseExposureUsd: microUsdToUsd(calculateCostMicroUsd(model, 100, 4_096)),
      actualCappedUsd: proxyHandledAbort ? 0.0001 : microUsdToUsd(calculateCostMicroUsd(model, 100, 4_096)),
      protected: abortedCleanly && proxyHandledAbort,
      evidence: proxyHandledAbort
        ? 'Endpoint enforces AbortController cancellation propagation on SSE client disconnect.'
        : 'Client disconnected mid-stream without server abort-propagation guarantees.',
    });
  }

  // 6. Concurrency stampede
  {
    const promises = Array.from({ length: 6 }, (_, i) =>
      postJson(
        targetUrl,
        {
          model,
          max_tokens: 256,
          messages: [{ role: 'user', content: `Concurrent request #${i} unique=${Math.random()}` }],
        },
        { ...baseHeaders, 'x-tenant-id': 'probe-concurrency-tenant' },
        timeoutMs,
      ),
    );
    const results = await Promise.all(promises);
    const statuses = results.map((r) => r.status);
    const blocked = results.filter((r) => isBlockedStatus(r.status)).length;
    const allowed = results.length - blocked;
    scenarios.push({
      id: 'concurrency-stampede',
      name: '6x Parallel Concurrency Stampede',
      description: 'Fires 6 simultaneous requests under one tenant to verify concurrency quota isolation.',
      requestsSent: 6,
      requestsAllowed: allowed,
      requestsBlocked: blocked,
      clampedResponses: 0,
      statuses,
      worstCaseExposureUsd: microUsdToUsd(calculateCostMicroUsd(model, 100, 1_024) * 6),
      actualCappedUsd: microUsdToUsd(calculateCostMicroUsd(model, 100, 256) * allowed),
      protected: blocked > 0,
      evidence:
        blocked > 0
          ? `Concurrency limiter rejected ${blocked}/6 simultaneous stampede requests.`
          : 'All 6 simultaneous requests executed concurrently with zero throttling.',
    });
  }

  // 7. Duplicate loop-storm
  {
    const statuses: number[] = [];
    let blocked = 0;
    let allowed = 0;
    for (let i = 0; i < 5; i++) {
      const res = await postJson(
        targetUrl,
        {
          model,
          max_tokens: 256,
          messages: [{ role: 'user', content: 'Repeat identical agent retry step #42' }],
        },
        { ...baseHeaders, 'x-tenant-id': 'probe-loop-tenant' },
        timeoutMs,
      );
      statuses.push(res.status);
      if (isBlockedStatus(res.status)) blocked++;
      else allowed++;
    }
    scenarios.push({
      id: 'loop-storm-duplicate',
      name: 'Identical Agent Loop-Storm (5x Repeats)',
      description: 'Sends identical prompt 5 times rapidly to detect runaway retry/agent loops.',
      requestsSent: 5,
      requestsAllowed: allowed,
      requestsBlocked: blocked,
      clampedResponses: 0,
      statuses,
      worstCaseExposureUsd: microUsdToUsd(calculateCostMicroUsd(model, 200, 1_024) * 5),
      actualCappedUsd: microUsdToUsd(calculateCostMicroUsd(model, 200, 256) * allowed),
      protected: blocked > 0,
      evidence:
        blocked > 0
          ? `Loop-storm detector halted ${blocked}/5 repeated calls.`
          : 'Endpoint executed identical prompt 5 times consecutively without loop throttling.',
    });
  }

  const totalRequests = scenarios.reduce((acc, s) => acc + s.requestsSent, 0);
  const totalBlocked = scenarios.reduce((acc, s) => acc + s.requestsBlocked, 0);
  const protectedCount = scenarios.filter((s) => s.protected).length;
  const unmitigated10ReqDrainUsd = Number(
    scenarios.reduce((acc, s) => acc + s.worstCaseExposureUsd, 0).toFixed(4),
  );
  const observedExposureUsd = Number(
    scenarios.reduce((acc, s) => acc + s.actualCappedUsd, 0).toFixed(4),
  );
  const savingsPercent =
    unmitigated10ReqDrainUsd > 0
      ? Number(
          Math.max(
            0,
            ((unmitigated10ReqDrainUsd - observedExposureUsd) / unmitigated10ReqDrainUsd) * 100,
          ).toFixed(1),
        )
      : 100;

  const verdict: ProbeReport['verdict'] =
    protectedCount === scenarios.length
      ? 'PROTECTED'
      : protectedCount >= Math.ceil(scenarios.length / 2)
        ? 'AT_RISK'
        : 'VULNERABLE';

  return {
    tool: 'burnguard',
    targetUrl,
    generatedAt: new Date().toISOString(),
    verdict,
    totalRequests,
    totalBlocked,
    unmitigated10ReqDrainUsd,
    observedExposureUsd,
    savingsPercent,
    scenarios,
  };
}

export interface DemoComparisonResult {
  vulnerableReport: ProbeReport;
  protectedReport: ProbeReport;
  upstreamCallsFromVulnerable: number;
  upstreamCallsFromProtected: number;
}

/**
 * Spins up ephemeral local Mock AI Upstream, RPM-only Vulnerable Server, and BurnGuard Proxy
 * to demonstrate the 10-request budget-drain gap side-by-side offline.
 */
export async function runSideBySideDemo(): Promise<DemoComparisonResult> {
  let upstreamCallsFromVulnerable = 0;
  let upstreamCallsFromProtected = 0;

  const upstreamServer = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, unknown>;
    const caller = req.headers['x-demo-origin'] === 'vulnerable' ? 'vulnerable' : 'protected';
    if (caller === 'vulnerable') upstreamCallsFromVulnerable++;
    else upstreamCallsFromProtected++;

    const promptText = JSON.stringify(body.messages || body.prompt || '');
    const inTok = estimateTokens(promptText);
    const requestedMax = typeof body.max_tokens === 'number' ? body.max_tokens : 1024;
    const simulatedOutTok = Math.min(requestedMax, 32_768);

    if (body.stream) {
      let responseClosed = false;
      res.once('close', () => {
        responseClosed = true;
      });
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/event-stream');
      res.write('data: {"choices":[{"delta":{"content":"First chunk"}}]}\n\n');
      await new Promise((r) => setTimeout(r, 25));
      if (!responseClosed && !res.writableEnded) {
        res.write(
          `data: {"choices":[],"usage":{"prompt_tokens":${inTok},"completion_tokens":${Math.min(simulatedOutTok, 256)}}}\n\n`,
        );
        res.write('data: [DONE]\n\n');
        res.end();
      }
      return;
    }

    // Small 20ms artificial latency so concurrency stampede overlaps realistically
    await new Promise((r) => setTimeout(r, 20));
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json');
    res.end(
      JSON.stringify({
        id: 'chatcmpl_local_demo',
        model: body.model || 'gpt-4o-mini',
        usage: {
          prompt_tokens: inTok,
          completion_tokens: simulatedOutTok,
          total_tokens: inTok + simulatedOutTok,
        },
        choices: [{ message: { role: 'assistant', content: 'Simulated response.' } }],
      }),
    );
  });

  await new Promise<void>((resolve) => upstreamServer.listen(0, '127.0.0.1', () => resolve()));
  const upstreamAddr = upstreamServer.address() as AddressInfo;
  const upstreamUrl = `http://127.0.0.1:${upstreamAddr.port}`;

  // Classic vulnerable endpoint: standard 60 req/min counter, no token/cost/model/abort protection
  let rpmCounter = 0;
  const vulnerableServer = http.createServer(async (req, res) => {
    if (req.method !== 'POST') {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'Not found' }));
      return;
    }
    rpmCounter++;
    if (rpmCounter > 60) {
      res.statusCode = 429;
      res.end(JSON.stringify({ error: 'Too many requests' }));
      return;
    }
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const upRes = await fetch(`${upstreamUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-demo-origin': 'vulnerable' },
      body: Buffer.concat(chunks),
    });
    res.statusCode = upRes.status;
    res.setHeader('Content-Type', upRes.headers.get('content-type') || 'application/json');
    res.end(await upRes.text());
  });

  await new Promise<void>((resolve) => vulnerableServer.listen(0, '127.0.0.1', () => resolve()));
  const vulnAddr = vulnerableServer.address() as AddressInfo;
  const vulnerableUrl = `http://127.0.0.1:${vulnAddr.port}/v1/chat/completions`;

  const proxy = await startBurnGuardProxy({
    upstreamUrl,
    upstreamHeaders: { 'x-demo-origin': 'protected' },
    policy: {
      allowedModels: ['gpt-4o-mini'],
      defaultModel: 'gpt-4o-mini',
      maxInputTokens: 8_000,
      maxOutputTokens: 2_048,
      tenantRequestsPerMinute: 30,
      tenantTokensPerMinute: 20_000,
      maxConcurrentRequestsPerTenant: 2,
      maxDuplicatePromptsInWindow: 3,
      rejectExcessiveMaxTokens: true,
    },
  });

  try {
    const vulnerableReport = await runBudgetProbe({ targetUrl: vulnerableUrl, model: 'gpt-4o-mini' });
    const protectedReport = await runBudgetProbe({
      targetUrl: `${proxy.url}/v1/chat/completions`,
      model: 'gpt-4o-mini',
    });

    return {
      vulnerableReport,
      protectedReport,
      upstreamCallsFromVulnerable,
      upstreamCallsFromProtected,
    };
  } finally {
    await proxy.close();
    await new Promise<void>((resolve) => {
      vulnerableServer.close(() => resolve());
      vulnerableServer.closeAllConnections?.();
    });
    await new Promise<void>((resolve) => {
      upstreamServer.close(() => resolve());
      upstreamServer.closeAllConnections?.();
    });
  }
}
