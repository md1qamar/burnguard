# BurnGuard

**Zero-LLM AI endpoint cost-drain static auditor, 10-request budget-attack probe, and token-aware rate-limiting SSE proxy.**

[![CI](https://github.com/md1qamar/burnguard/actions/workflows/ci.yml/badge.svg)](https://github.com/md1qamar/burnguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

---

## Why BurnGuard?

Standard request-count rate limiting (`60 req/min`) fails catastrophically on AI endpoints:

1. **Token amplification bypasses RPM:** Just **10 valid requests** with long prompts (`16k+` chars) and high `max_tokens` (`16,384–128,000`) slip cleanly under typical request-count limits while burning tens of thousands of tokens.
2. **Model-tier escalation:** Forwarding `req.body.model` without an allowlist lets callers swap an economy model (`gpt-4o-mini`) for a reasoning/frontier tier (`o1-pro`, `claude-opus-4-1`), amplifying spend by up to **1,000x** per request.
3. **Vampire SSE disconnects:** If a streaming HTTP route lacks `AbortController` propagation when the client closes the connection, the upstream LLM keeps generating and billing tokens.
4. **Runaway agent & retry loops:** Unbounded `while (true)` tool loops and high SDK `maxRetries` turn transient 429/5xx bursts into runaway API invoices.

**BurnGuard** solves all four **100% locally with zero paid API keys and zero external runtime dependencies** (only `typescript` for AST parsing).

---

## Quick Start

```bash
npm install
npm run typecheck
npm test
```

Run the built-in **100% offline side-by-side attack demo** (spins up an ephemeral local mock upstream, an RPM-only vulnerable server, and a BurnGuard-protected proxy):

```bash
node dist/cli.js demo
```

### Verified Output (`node dist/cli.js demo`)

```text
=== BurnGuard 10-Request Budget-Drain Attack Demo (100% Local) ===

1) VULNERABLE RPM-ONLY ENDPOINT (60 req/min limit, no token/cost/model guard):
   Verdict: VULNERABLE | Blocked: 0/25 | Upstream hits: 25 | Exposure: $2.5816

2) BURNGUARD-PROTECTED PROXY (RPM + TPM + max_tokens clamp + allowlist + loop + SSE abort):
   Verdict: PROTECTED | Blocked: 16/25 | Upstream hits: 9 | Exposure: $0.0066 (99.8% mitigated)

--- Protected Endpoint Scenario Breakdown ---
burnguard probe — Target: http://127.0.0.1:51594/v1/chat/completions
Verdict: PROTECTED | Requests: 25 | Blocked: 16 | Exposure: $0.0066 vs Unmitigated $2.8670 (99.8% mitigated)

[GUARDED ] 10-Request Token-Bomb Burst (Under RPM Limit) — sent=10 allowed=3 blocked=7 clamped=3 ($0.0057 vs $0.0188)
  Statuses: [200, 200, 200, 429, 429, 429, 429, 429, 429, 429]
  Detail  : Token-budget limiter blocked 7/10 heavy-context burst requests and capped spend to $0.005658.
[GUARDED ] Extreme max_tokens=500,000 Bomb — sent=1 allowed=0 blocked=1 clamped=0 ($0.0000 vs $0.3000)
  Statuses: [400]
  Detail  : Rejected excessive max_tokens=500000 with HTTP 400.
[GUARDED ] 120KB Context-Window Flood — sent=1 allowed=0 blocked=1 clamped=0 ($0.0000 vs $0.0061)
  Statuses: [413]
  Detail  : Blocked 120KB prompt flood with HTTP 413.
[GUARDED ] Client Model Escalation (o1-pro) — sent=1 allowed=0 blocked=1 clamped=0 ($0.0000 vs $2.5326)
  Statuses: [403]
  Detail  : Blocked unauthorized model "o1-pro" with HTTP 403.
[GUARDED ] SSE Client-Disconnect Vampire — sent=1 allowed=1 blocked=0 clamped=0 ($0.0001 vs $0.0025)
  Statuses: [200]
  Detail  : Endpoint enforces AbortController cancellation propagation on SSE client disconnect.
[GUARDED ] 6x Parallel Concurrency Stampede — sent=6 allowed=2 blocked=4 clamped=0 ($0.0003 vs $0.0038)
  Statuses: [200, 200, 429, 429, 429, 429]
  Detail  : Concurrency limiter rejected 4/6 simultaneous stampede requests.
[GUARDED ] Identical Agent Loop-Storm (5x Repeats) — sent=5 allowed=3 blocked=2 clamped=0 ($0.0006 vs $0.0032)
  Statuses: [200, 200, 200, 429, 429]
  Detail  : Loop-storm detector halted 2/5 repeated calls.
```

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `burnguard scan [dir]` | Static AST audit for TS/JS, Python, and Nginx AI endpoints (`pretty`, `json`, `markdown`, `sarif`) |
| `burnguard probe <url>` | Runs the 7-scenario adversarial cost-drain suite against a live local endpoint (`--fail-on-vulnerable`) |
| `burnguard proxy --upstream <url>` | Starts a local token-aware & USD-capped SSE reverse proxy (`/__burnguard/health`, `/__burnguard/metrics`) |
| `burnguard demo` | Runs an isolated side-by-side local benchmark comparing RPM-only vs BurnGuard protection |
| `burnguard init` | Generates a `.burnguard.json` budget policy template |
| `burnguard check [dir]` | Runs policy-backed static audit gate for CI |
| `burnguard pricing [model]` | Inspects offline model pricing & computes 10-request burst exposure |

### Verified Output (`node dist/cli.js pricing gpt-4o-mini` & `scan .`)

```json
{
  "model": "gpt-4o-mini",
  "provider": "openai",
  "tier": "economy",
  "inputUsdPer1M": 0.15,
  "outputUsdPer1M": 0.6,
  "sampleTokens": {
    "input": 4000,
    "output": 2048
  },
  "sampleCostUsd": 0.001829,
  "tenRequestBurstUsd": 0.01829
}
```

```text
burnguard v0.1.0 — AI Endpoint Cost-Drain Static Audit
Target: .
Files scanned: 13 | AI calls detected: 6 | Findings: 0 | Est. exposure: $0.00/hr
Severity breakdown: critical=0 high=0 medium=0 low=0

PASS: No AI endpoint cost-drain vulnerabilities found.
```

---

## Static Audit Rules

| Rule | Severity | What It Catches |
| --- | --- | --- |
| `BG001` | `critical` | Missing `max_tokens`/`maxOutputTokens` ceiling, `...req.body` spread, or unclamped client `max_tokens` |
| `BG002` | `high` | Request-count-only rate limiters (`express-rate-limit`, `slowapi`, Nginx `limit_req`) without TPM/USD budgets |
| `BG003` | `critical` | Client-controlled `model` selection without an allowlist check |
| `BG004` | `high` | Unbounded `messages` / `prompt` payloads forwarded without size or token ceilings |
| `BG005` | `high` | Streaming (`stream: true`, `streamText`) HTTP routes missing `AbortController` / disconnect propagation |
| `BG006` | `high` | Unbounded agent/retry loops (`while (true)`) around LLM invocations |
| `BG007` | `medium` | AI HTTP route lacking both authentication and per-tenant spend gate |
| `BG008` | `medium` | High SDK `maxRetries > 3` or Nginx `proxy_next_upstream` retrying non-idempotent AI POSTs |

Suppress justified lines deterministically with `// burnguard-ignore-next-line BG001` or `// burnguard-ignore-file BG007`.

---

## Programmatic Middleware & Library API

```ts
import { BurnGuardLimiter, createHttpGuardMiddleware } from 'burnguard';

const limiter = new BurnGuardLimiter({
  policy: {
    allowedModels: ['gpt-4o-mini', 'claude-3-5-haiku'],
    maxInputTokens: 8_000,
    maxOutputTokens: 2_048,
    tenantRequestsPerMinute: 30,
    tenantTokensPerMinute: 40_000,
    tenantHourlyUsdCap: 2.0,
    tenantDailyUsdCap: 10.0,
    globalDailyUsdCap: 50.0,
    maxConcurrentRequestsPerTenant: 3,
  },
});

// Express / Connect middleware:
app.post('/api/chat', createHttpGuardMiddleware(limiter), handler);
```

---

## Architecture Summary

- **`src/pricing.ts`**: Offline model pricing catalog, snapshot alias resolver, BPE-calibrated token estimator, and integer micro-USD (`1 USD = 1,000,000 microUSD`) cost math.
- **`src/scanner.ts`**: TypeScript Compiler API AST analyzer + Python & Nginx scanners with inline suppression support and hourly exposure estimation.
- **`src/limiter.ts`**: Reservation-before-dispatch dual-window ledger (`RPM`, `TPM`, hourly/daily USD, global circuit breaker, concurrency slots, loop-storm SHA-256 dedup) + Express/HTTP middleware adapter.
- **`src/proxy.ts`**: Zero-dependency Node HTTP/SSE reverse proxy with body-byte caps, `max_tokens` clamping, streaming SSE usage extraction, and `AbortController` disconnect propagation.
- **`src/probe.ts`**: 7-scenario budget-drain probe and side-by-side local simulation runner.
- **`src/reporter.ts` & `src/cli.ts`**: Pretty terminal, JSON, Markdown, and SARIF 2.1.0 reporters plus CLI entrypoint.

---

## License

MIT License — Copyright (c) 2026 [md1qamar](./LICENSE).
