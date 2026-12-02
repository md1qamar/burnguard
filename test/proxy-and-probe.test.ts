import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runCli } from '../src/cli.js';
import { runSideBySideDemo, startBurnGuardProxy } from '../src/index.js';

test('startBurnGuardProxy enforces budget, clamps tokens, reconciles SSE usage, and propagates client aborts', async () => {
  let upstreamCalls = 0;
  let lastUpstreamBody: Record<string, unknown> = {};
  let sawUpstreamAbort = false;

  const upstream = http.createServer(async (req, res) => {
    upstreamCalls++;
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
    lastUpstreamBody = body;

    if (body.stream) {
      res.once('close', () => {
        if (!res.writableFinished) {
          sawUpstreamAbort = true;
        }
      });
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/event-stream');
      res.write('data: {"choices":[{"delta":{"content":"chunk-1"}}]}\n\n');
      if (JSON.stringify(body.messages).includes('HANG_FOR_ABORT')) {
        await new Promise((r) => setTimeout(r, 150));
      }
      if (!res.writableEnded) {
        res.write('data: {"choices":[],"usage":{"prompt_tokens":18,"completion_tokens":42}}\n\n');
        res.write('data: [DONE]\n\n');
        res.end();
      }
      return;
    }

    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json');
    res.end(
      JSON.stringify({
        model: body.model,
        usage: { prompt_tokens: 25, completion_tokens: 30, total_tokens: 55 },
        choices: [{ message: { role: 'assistant', content: 'ok' } }],
      }),
    );
  });

  await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', () => resolve()));
  const upstreamAddr = upstream.address() as AddressInfo;

  const proxy = await startBurnGuardProxy({
    upstreamUrl: `http://127.0.0.1:${upstreamAddr.port}`,
    maxBodyBytes: 4096,
    policy: {
      allowedModels: ['gpt-4o-mini'],
      maxOutputTokens: 512,
      rejectExcessiveMaxTokens: false,
      tenantTokensPerMinute: 10_000,
    },
  });

  try {
    // Health endpoint
    const health = await fetch(`${proxy.url}/__burnguard/health`);
    assert.equal(health.status, 200);

    // 1. Disallowed model blocked without touching upstream
    const badModel = await fetch(`${proxy.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-tenant-id': 'tenant-a' },
      body: JSON.stringify({ model: 'o1-pro', messages: [{ role: 'user', content: 'hi' }] }),
    });
    assert.equal(badModel.status, 403);
    assert.equal(upstreamCalls, 0);

    // 2. Clamped max_tokens forwarded & actual JSON usage reconciled
    const okJson = await fetch(`${proxy.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-tenant-id': 'tenant-a' },
      body: JSON.stringify({
        model: 'gpt-4o-mini',
        max_tokens: 99_999,
        messages: [{ role: 'user', content: 'hello' }],
      }),
    });
    assert.equal(okJson.status, 200);
    assert.equal(okJson.headers.get('x-burnguard-clamped-max-tokens'), '512');
    assert.equal(lastUpstreamBody.max_tokens, 512);
    assert.equal(upstreamCalls, 1);

    // 3. Complete SSE stream reconciles SSE usage event
    const okSse = await fetch(`${proxy.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-tenant-id': 'tenant-a' },
      body: JSON.stringify({
        model: 'gpt-4o-mini',
        stream: true,
        messages: [{ role: 'user', content: 'stream complete' }],
      }),
    });
    assert.equal(okSse.status, 200);
    await okSse.text();

    // 4. Aborted SSE stream propagates AbortSignal to upstream
    const abortCtrl = new AbortController();
    const abortRes = await fetch(`${proxy.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-tenant-id': 'tenant-b' },
      body: JSON.stringify({
        model: 'gpt-4o-mini',
        stream: true,
        messages: [{ role: 'user', content: 'HANG_FOR_ABORT' }],
      }),
      signal: abortCtrl.signal,
    });
    const reader = abortRes.body!.getReader();
    await reader.read();
    abortCtrl.abort('client-closed');
    await reader.cancel().catch(() => {});
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(sawUpstreamAbort, true);

    // 5. Giant raw HTTP body (> maxBodyBytes) returns 413
    const hugeRes = await fetch(`${proxy.url}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-tenant-id': 'tenant-c' },
      body: JSON.stringify({ model: 'gpt-4o-mini', prompt: 'x'.repeat(8000) }),
    });
    assert.equal(hugeRes.status, 413);

    const metricsRes = await fetch(`${proxy.url}/__burnguard/metrics`);
    const metrics = (await metricsRes.json()) as {
      totalAllowedRequests: number;
      totalBlockedRequests: number;
      activeReservations: number;
      tenants: Array<{ tenantId: string; tpmUsed: number }>;
    };
    assert.equal(metrics.totalAllowedRequests, 3);
    assert.equal(metrics.totalBlockedRequests, 1);
    assert.equal(metrics.activeReservations, 0);
    const tenantA = metrics.tenants.find((t) => t.tenantId === 'tenant-a')!;
    // 55 (JSON) + 60 (SSE) = 115 tokens reconciled
    assert.equal(tenantA.tpmUsed, 115);
  } finally {
    await proxy.close();
    await new Promise<void>((resolve) => {
      upstream.close(() => resolve());
      upstream.closeAllConnections?.();
    });
  }
});

test('runSideBySideDemo proves RPM-only endpoint is VULNERABLE while BurnGuard proxy is PROTECTED', async () => {
  const demo = await runSideBySideDemo();
  assert.equal(demo.vulnerableReport.verdict, 'VULNERABLE');
  assert.equal(demo.vulnerableReport.totalBlocked, 0);
  assert.equal(demo.upstreamCallsFromVulnerable, 25);

  assert.equal(demo.protectedReport.verdict, 'PROTECTED');
  assert.ok(demo.protectedReport.totalBlocked >= 14);
  assert.ok(demo.protectedReport.savingsPercent > 95);
  assert.ok(demo.upstreamCallsFromProtected < demo.upstreamCallsFromVulnerable);
  for (const scenario of demo.protectedReport.scenarios) {
    assert.equal(scenario.protected, true, `Expected scenario ${scenario.id} to be protected`);
  }
});

test('CLI commands init, pricing, scan, and demo run cleanly end-to-end', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'burnguard-cli-'));
  try {
    const policyOut = path.join(dir, '.burnguard.json');
    assert.equal(await runCli(['init', '--out', policyOut]), 0);
    assert.ok(fs.existsSync(policyOut));

    assert.equal(await runCli(['pricing', 'gpt-4o-mini']), 0);

    fs.writeFileSync(
      path.join(dir, 'route.ts'),
      `export async function POST(req: any) { return openai.chat.completions.create({ model: req.body.model, messages: req.body.messages }); }`,
      'utf8',
    );
    const sarifOut = path.join(dir, 'out.sarif');
    const scanCode = await runCli(['scan', dir, '--format', 'sarif', '--out', sarifOut]);
    assert.equal(scanCode, 1);
    assert.ok(fs.existsSync(sarifOut));

    assert.equal(await runCli(['demo']), 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
