import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import type { IncomingMessage, ServerResponse } from 'node:http';
import test from 'node:test';
import {
  BurnGuardLimiter,
  calculateCostMicroUsd,
  createHttpGuardMiddleware,
  estimateRequestInputTokens,
  estimateTokens,
  microUsdToUsd,
  resolveModelSpec,
} from '../src/index.js';

test('resolveModelSpec handles exact, provider-prefixed, dated snapshots, local, and unknown models', () => {
  const mini = resolveModelSpec('gpt-4o-mini');
  assert.equal(mini.provider, 'openai');
  assert.equal(mini.inputUsdPer1M, 0.15);

  const prefixed = resolveModelSpec('openai/gpt-4o-2024-11-20');
  assert.equal(prefixed.provider, 'openai');
  assert.equal(prefixed.outputUsdPer1M, 10.0);

  const claudeSnap = resolveModelSpec('claude-3-5-haiku-20241022');
  assert.equal(claudeSnap.provider, 'anthropic');
  assert.equal(claudeSnap.tier, 'economy');

  const local = resolveModelSpec('ollama/llama3.3');
  assert.equal(local.provider, 'local');
  assert.equal(local.inputUsdPer1M, 0);

  const unknown = resolveModelSpec('mystery-mega-model-x');
  assert.equal(unknown.provider, 'unknown');
  assert.ok(unknown.outputUsdPer1M > 0);
});

test('token and cost estimation are deterministic and integer micro-USD safe', () => {
  assert.equal(estimateTokens(''), 0);
  const prose = estimateTokens('Hello world this is a normal prompt for an assistant.');
  const jsonHeavy = estimateTokens('{"a":1,"b":[2,3,4],"c":{"d":"e"}}');
  assert.ok(prose >= 10 && prose <= 20);
  assert.ok(jsonHeavy >= prose - 5);

  const msgTokens = estimateRequestInputTokens({
    messages: [
      { role: 'system', content: 'Be concise.' },
      { role: 'user', content: 'Explain rate limiting.' },
    ],
  });
  assert.ok(msgTokens >= 15);

  // 1,000,000 input + 1,000,000 output on gpt-4o-mini = $0.15 + $0.60 = $0.75 = 750,000 microUSD
  const micro = calculateCostMicroUsd('gpt-4o-mini', 1_000_000, 1_000_000);
  assert.equal(micro, 750_000);
  assert.equal(microUsdToUsd(micro), 0.75);
});

test('BurnGuardLimiter enforces allowlist, bounds, clamping, and reservation reconciliation', () => {
  let nowMs = 1_000_000;
  const limiter = new BurnGuardLimiter({
    now: () => nowMs,
    policy: {
      allowedModels: ['gpt-4o-mini'],
      defaultModel: 'gpt-4o-mini',
      maxInputTokens: 500,
      maxOutputTokens: 1_000,
      maxMessages: 4,
      tenantRequestsPerMinute: 10,
      tenantTokensPerMinute: 3_000,
      rejectExcessiveMaxTokens: true,
    },
  });

  // Model escalation blocked (even o1-pro vs gpt-4o)
  const badModel = limiter.reserve({ tenantId: 't1', model: 'o1-pro', prompt: 'hi' });
  assert.equal(badModel.allowed, false);
  assert.equal(badModel.code, 'MODEL_NOT_ALLOWED');
  assert.equal(badModel.httpStatus, 403);

  const similarNamedModel = limiter.reserve({ tenantId: 't1', model: 'gpt-4o', prompt: 'hi' });
  assert.equal(similarNamedModel.allowed, false);
  assert.equal(similarNamedModel.code, 'MODEL_NOT_ALLOWED');

  // Dated snapshot of allowed model succeeds
  const datedAllowed = limiter.reserve({
    tenantId: 't1',
    model: 'gpt-4o-mini-2024-07-18',
    prompt: 'hello',
    maxTokens: 500,
  });
  assert.equal(datedAllowed.allowed, true);
  limiter.settle(datedAllowed.reservation!.id, { actualInputTokens: 10, actualOutputTokens: 20 });

  // Too many messages
  const tooManyMsgs = limiter.reserve({
    tenantId: 't1',
    messages: [{ content: '1' }, { content: '2' }, { content: '3' }, { content: '4' }, { content: '5' }],
  });
  assert.equal(tooManyMsgs.allowed, false);
  assert.equal(tooManyMsgs.code, 'MESSAGES_TOO_MANY');

  // Input bomb
  const inputBomb = limiter.reserve({
    tenantId: 't1',
    prompt: 'word '.repeat(1_200),
  });
  assert.equal(inputBomb.allowed, false);
  assert.equal(inputBomb.code, 'INPUT_TOO_LARGE');
  assert.equal(inputBomb.httpStatus, 413);

  // Excessive max_tokens rejected when rejectExcessiveMaxTokens=true
  const maxBomb = limiter.reserve({
    tenantId: 't1',
    prompt: 'ok',
    maxTokens: 50_000,
  });
  assert.equal(maxBomb.allowed, false);
  assert.equal(maxBomb.code, 'MAX_TOKENS_EXCESSIVE');

  // Clamping mode when rejectExcessiveMaxTokens=false
  const clampLimiter = new BurnGuardLimiter({
    now: () => nowMs,
    policy: {
      allowedModels: ['gpt-4o-mini'],
      maxOutputTokens: 512,
      rejectExcessiveMaxTokens: false,
      tenantTokensPerMinute: 2_000,
    },
  });
  const clamped = clampLimiter.reserve({ tenantId: 't2', prompt: 'hello world', maxTokens: 10_000 });
  assert.equal(clamped.allowed, true);
  assert.equal(clamped.clampedMaxTokens, 512);

  // Reconcile actual low usage -> refunds TPM budget for subsequent request
  clampLimiter.settle(clamped.reservation!.id, { actualInputTokens: 5, actualOutputTokens: 15 });
  // Idempotent double settle must not underflow concurrency
  clampLimiter.settle(clamped.reservation!.id, { actualInputTokens: 5, actualOutputTokens: 15 });
  const snap = clampLimiter.getSnapshot();
  assert.equal(snap.activeReservations, 0);
  assert.equal(snap.tenants[0].tpmUsed, 20);
  assert.equal(snap.tenants[0].activeConcurrent, 0);
});

test('BurnGuardLimiter enforces concurrency, loop-storm, TPM, daily USD caps, and window resets', () => {
  let nowMs = 10_000_000;
  const limiter = new BurnGuardLimiter({
    now: () => nowMs,
    policy: {
      allowedModels: ['gpt-4o-mini'],
      maxOutputTokens: 1_000,
      tenantRequestsPerMinute: 20,
      tenantTokensPerMinute: 5_000,
      tenantHourlyUsdCap: 0.005,
      tenantDailyUsdCap: 0.006,
      globalDailyUsdCap: 0.008,
      maxConcurrentRequestsPerTenant: 2,
      loopWindowMs: 10_000,
      maxDuplicatePromptsInWindow: 2,
      rejectExcessiveMaxTokens: true,
    },
  });

  // Concurrency cap (max 2)
  const r1 = limiter.reserve({ tenantId: 't1', prompt: 'unique-a', maxTokens: 200 });
  const r2 = limiter.reserve({ tenantId: 't1', prompt: 'unique-b', maxTokens: 200 });
  const r3 = limiter.reserve({ tenantId: 't1', prompt: 'unique-c', maxTokens: 200 });
  assert.equal(r1.allowed, true);
  assert.equal(r2.allowed, true);
  assert.equal(r3.allowed, false);
  assert.equal(r3.code, 'CONCURRENCY_LIMIT');

  limiter.settle(r1.reservation!.id, { actualInputTokens: 10, actualOutputTokens: 10 });
  limiter.settle(r2.reservation!.id, { actualInputTokens: 10, actualOutputTokens: 10 });

  // Loop-storm guard (max 2 duplicates in 10s)
  const d1 = limiter.reserve({ tenantId: 't1', prompt: 'stuck-loop', maxTokens: 100 });
  limiter.settle(d1.reservation!.id, { actualInputTokens: 5, actualOutputTokens: 5 });
  const d2 = limiter.reserve({ tenantId: 't1', prompt: 'stuck-loop', maxTokens: 100 });
  limiter.settle(d2.reservation!.id, { actualInputTokens: 5, actualOutputTokens: 5 });
  const d3 = limiter.reserve({ tenantId: 't1', prompt: 'stuck-loop', maxTokens: 100 });
  assert.equal(d3.allowed, false);
  assert.equal(d3.code, 'LOOP_STORM_DETECTED');

  // Advance clock past loop window -> loop clears
  nowMs += 11_000;
  const d4 = limiter.reserve({ tenantId: 't1', prompt: 'stuck-loop', maxTokens: 100 });
  assert.equal(d4.allowed, true);
  limiter.settle(d4.reservation!.id, { actualInputTokens: 5, actualOutputTokens: 5 });

  // Hourly / Daily / Global budget circuit breaker using heavy settled usage
  const heavy = limiter.reserve({ tenantId: 't1', prompt: 'heavy-ok', maxTokens: 1000 });
  assert.equal(heavy.allowed, true);
  // 9000 output tokens on gpt-4o-mini = $0.0054 > $0.005 hourly cap
  limiter.settle(heavy.reservation!.id, { actualInputTokens: 100, actualOutputTokens: 9000 });

  // Advance 65s past the 1-minute TPM window so hourly USD cap is tested cleanly
  nowMs += 65_000;
  const blockedHourly = limiter.reserve({ tenantId: 't1', prompt: 'after-hourly', maxTokens: 500 });
  assert.equal(blockedHourly.allowed, false);
  assert.equal(blockedHourly.code, 'TENANT_HOURLY_BUDGET');

  // Advance 61 minutes -> hourly resets, daily cap ($0.006) allows a small request (400 maxTokens)
  nowMs += 61 * 60_000;
  const afterHour = limiter.reserve({ tenantId: 't1', prompt: 'next-hour', maxTokens: 400 });
  assert.equal(afterHour.allowed, true);
  limiter.settle(afterHour.reservation!.id, { actualInputTokens: 100, actualOutputTokens: 800 });

  const blockedDaily = limiter.reserve({ tenantId: 't1', prompt: 'over-daily', maxTokens: 1000 });
  assert.equal(blockedDaily.allowed, false);
  assert.equal(blockedDaily.code, 'TENANT_DAILY_BUDGET');

  // Another tenant hits global circuit breaker ($0.008)
  const other = limiter.reserve({ tenantId: 't2', prompt: 't2-req', maxTokens: 1000 });
  assert.equal(other.allowed, true);
  limiter.settle(other.reservation!.id, { actualInputTokens: 100, actualOutputTokens: 4000 });
  const globalBlocked = limiter.reserve({ tenantId: 't3', prompt: 't3-req', maxTokens: 1000 });
  assert.equal(globalBlocked.allowed, false);
  assert.equal(globalBlocked.code, 'GLOBAL_DAILY_BUDGET');
  assert.equal(globalBlocked.httpStatus, 503);

  // Advance 25 hours -> daily & global budgets reset
  nowMs += 25 * 3_600_000;
  const nextDay = limiter.reserve({ tenantId: 't3', prompt: 'fresh-day', maxTokens: 500 });
  assert.equal(nextDay.allowed, true);
  limiter.settle(nextDay.reservation!.id, { actualInputTokens: 10, actualOutputTokens: 10 });
});

test('createHttpGuardMiddleware blocks escalated model and clamps max_tokens on Express-style req/res', () => {
  const limiter = new BurnGuardLimiter({
    policy: {
      allowedModels: ['gpt-4o-mini'],
      maxOutputTokens: 512,
      rejectExcessiveMaxTokens: false,
    },
  });
  const middleware = createHttpGuardMiddleware(limiter);

  const makeRes = () => {
    const res = new EventEmitter() as EventEmitter & {
      headers: Record<string, string>;
      statusCode: number;
      writableEnded: boolean;
      body: string;
      setHeader: (k: string, v: string) => void;
      end: (chunk?: string) => void;
    };
    res.headers = {};
    res.statusCode = 200;
    res.writableEnded = false;
    res.body = '';
    res.setHeader = (k, v) => {
      res.headers[k.toLowerCase()] = v;
    };
    res.end = (chunk = '') => {
      res.body = chunk;
      res.writableEnded = true;
      res.emit('close');
    };
    return res;
  };

  // Blocked request
  const badReq = {
    headers: { 'x-tenant-id': 'acme' },
    socket: { remoteAddress: '127.0.0.1' },
    body: { model: 'o1-pro', prompt: 'hi' },
  } as unknown as IncomingMessage & { body: Record<string, unknown> };
  const badRes = makeRes();
  let nextCalled = false;
  middleware(badReq, badRes as unknown as ServerResponse, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, false);
  assert.equal(badRes.statusCode, 403);
  assert.equal(badRes.headers['x-burnguard-status'], 'blocked');

  // Allowed + clamped request
  const goodReq = {
    headers: { 'x-tenant-id': 'acme' },
    socket: { remoteAddress: '127.0.0.1' },
    body: { model: 'gpt-4o-mini', max_tokens: 9999, prompt: 'hello' },
  } as unknown as IncomingMessage & { body: Record<string, unknown> };
  const goodRes = makeRes();
  let goodNext = false;
  middleware(goodReq, goodRes as unknown as ServerResponse, () => {
    goodNext = true;
  });
  assert.equal(goodNext, true);
  assert.equal(goodReq.body.max_tokens, 512);
  goodRes.end('done');
  assert.equal(limiter.getSnapshot().activeReservations, 0);
});
