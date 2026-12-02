<div align="center">

<img src="./assets/hero.svg" width="100%" alt="BurnGuard — Zero-LLM AI Endpoint Cost-Drain Firewall, Probe & SSE Proxy" />

<br />

[![CI](https://img.shields.io/github/actions/workflow/status/md1qamar/burnguard/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI)](https://github.com/md1qamar/burnguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/LICENSE-MIT-0B1220?style=for-the-badge&labelColor=1E293B&color=38BDF8)](./LICENSE)
[![Zero Paid APIs](https://img.shields.io/badge/PAID%20APIS-ZERO%20%28100%25%20LOCAL%29-0B1220?style=for-the-badge&labelColor=065F46&color=10B981)](#why-burnguard)
[![TypeScript](https://img.shields.io/badge/TYPESCRIPT-AST%20%2B%20PROXY-0B1220?style=for-the-badge&logo=typescript&logoColor=white&labelColor=1E293B&color=3178C6)](#architecture)
[![Node](https://img.shields.io/badge/NODE-%3E%3D20-0B1220?style=for-the-badge&logo=nodedotjs&logoColor=white&labelColor=1E293B&color=339933)](#quick-start)

**Your `/api/chat` route has `rateLimit({ max: 60 })`. You think you're protected.**
<br />
<sub>Then <b>10 requests</b> with 16k prompts, unclamped <code>max_tokens</code>, and <code>"model": "o1-pro"</code> drain your API balance before your alert email even fires.</sub>

<br />

[Live Attack Demo](#-see-10-requests-bypass-60-rpm-live) · [Why RPM Fails](#-the-60-rpm-illusion) · [4-Step Defense](#-how-burnguard-stops-the-bleed) · [Quick Start](#-30-second-quick-start) · [AST Rules](#-static-audit-rules-bg001bg008) · [Middleware](#-drop-in-middleware) · [Agent Skill](#-ai-coding-agent-skill)

</div>

---

## ⚡ See 10 Requests Bypass 60 RPM (Live)

BurnGuard ships with a **100% offline, zero-key attack simulator** (`burnguard demo`). It spins up a standard RPM-limited endpoint side-by-side against a BurnGuard-protected proxy and fires 25 adversarial requests across 7 real-world budget-drain vectors:

<div align="center">
  <img src="./assets/demo.gif" width="96%" alt="BurnGuard 10-Request Budget-Drain Attack Demo: Vulnerable RPM-Only vs Protected BurnGuard Proxy" />
</div>

<details>
<summary><b>📋 View raw verified output from <code>node dist/cli.js demo</code></b></summary>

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

</details>

---

## 🔥 The "60 RPM" Illusion

Traditional web rate limiters assume every `POST` request costs roughly the same CPU. **LLM endpoints break that assumption by 1,000x:**

```ts
// ❌ Looks "protected" in code review — drains your API budget overnight
app.post('/api/chat', rateLimit({ windowMs: 60_000, max: 60 }), async (req, res) => {
  const completion = await openai.chat.completions.create({
    ...req.body, // 🚨 lets attacker set model="o1-pro", max_tokens=100000, 120KB messages
  });
  res.json(completion);
});
```

| Attack Vector | `express-rate-limit` / Nginx `limit_req` | **BurnGuard** |
| :--- | :---: | :---: |
| **10-request heavy-context burst** (under RPM) | ❌ `200 OK` on all 10 | ✅ **Blocked via TPM + micro-USD budget** (`429`) |
| **Client sets `model: "o1-pro"`** (`1,000x` price jump) | ❌ Forwarded directly | ✅ **Strict `allowedModels` allowlist** (`403`) |
| **Client sets `max_tokens: 500000`** | ❌ Upstream generates max tokens | ✅ **Rejected (`400`) or clamped to ceiling** |
| **120KB prompt context bomb** | ❌ Forwarded to provider | ✅ **Pre-flight token estimate + byte cap** (`413`) |
| **Client closes browser mid-SSE stream** | ❌ Upstream keeps generating & billing | ✅ **`AbortController` cancels upstream** immediately |
| **Runaway agent retry loop** | ❌ Bills every identical iteration | ✅ **SHA-256 prompt dedup & concurrency cap** (`429`) |
| **Static CI prevention before deploy** | ❌ None | ✅ **TS/JS/Python/Nginx AST scan + SARIF 2.1.0** |

---

## 🛡️ How BurnGuard Stops the Bleed

<div align="center">
  <img src="./assets/architecture.svg" width="100%" alt="BurnGuard 4-Step Reservation-Before-Dispatch Pipeline vs RPM-Only Rate Limiting" />
</div>

Unlike naive post-hoc trackers that only log spend *after* the invoice hits, BurnGuard enforces **reservation-before-dispatch**:
1. **Validate & Clamp** the model allowlist, prompt token estimate, message count, and `max_tokens` ceiling *before* touching upstream.
2. **Deduplicate & Throttle** identical agent retry storms (SHA-256 window) and concurrent stream slots per tenant.
3. **Reserve Worst-Case Spend** (`estimatedInputTokens + clampedMaxTokens`) in integer **micro-USD** (`1 USD = 1,000,000 microUSD`) across tenant RPM, TPM, hourly/daily USD caps, and a global daily circuit breaker.
4. **Propagate SSE Aborts & Reconcile** exact usage from JSON or streaming SSE frames—refunding unused reserved tokens and cancelling upstream immediately if the client disconnects.

---

## 🚀 30-Second Quick Start

```bash
git clone https://github.com/md1qamar/burnguard.git
cd burnguard
npm install
npm run typecheck
npm test
```

### 1. Run the 10-request attack demo offline (zero keys needed)
```bash
node dist/cli.js demo
```

### 2. Audit any repo for vulnerable AI routes (`TS/JS`, `Python`, `Nginx`)
```bash
node dist/cli.js scan /path/to/your-app --format pretty --fail-on high
node dist/cli.js scan /path/to/your-app --format sarif --out burnguard.sarif
```

<details>
<summary><b>✅ Verified self-scan output (<code>node dist/cli.js scan .</code>)</b></summary>

```text
burnguard v0.1.0 — AI Endpoint Cost-Drain Static Audit
Target: .
Files scanned: 13 | AI calls detected: 6 | Findings: 0 | Est. exposure: $0.00/hr
Severity breakdown: critical=0 high=0 medium=0 low=0

PASS: No AI endpoint cost-drain vulnerabilities found.
```

</details>

### 3. Probe your running local dev server or AI gateway
```bash
node dist/cli.js probe http://127.0.0.1:3000/api/chat --model gpt-4o-mini --fail-on-vulnerable
```

### 4. Put BurnGuard in front of Ollama, vLLM, GoModel, or OpenAI-compatible gateways
```bash
node dist/cli.js init --out .burnguard.json
node dist/cli.js proxy --upstream http://127.0.0.1:11434 --port 8787 --rpm 30 --tpm 40000 --daily-usd 10
```
Live telemetry is served at `GET http://127.0.0.1:8787/__burnguard/metrics` and `GET /__burnguard/health`.

---

## 🔍 Static Audit Rules (`BG001`–`BG008`)

| Rule | Severity | What BurnGuard Catches in Code & Configs |
| :--- | :--- | :--- |
| **`BG001`** | `critical` | Missing `max_tokens`/`maxOutputTokens`, `...req.body` spread, or unclamped client `max_tokens` |
| **`BG002`** | `high` | Request-count-only limiters (`express-rate-limit`, `slowapi`, Nginx `limit_req`) on AI endpoints without TPM/USD caps |
| **`BG003`** | `critical` | Client-controlled `model` selection forwarded without an allowlist check |
| **`BG004`** | `high` | Unbounded `messages` / `prompt` payloads passed without length or estimated token ceilings |
| **`BG005`** | `high` | Streaming (`stream: true`, `streamText`, `.messages.stream`) HTTP routes missing `AbortController` propagation |
| **`BG006`** | `high` | Unbounded agent or retry loops (`while (true)`) around LLM invocations |
| **`BG007`** | `medium` | AI HTTP routes lacking both authentication and per-tenant spend gate |
| **`BG008`** | `medium` | High SDK `maxRetries > 3` or Nginx `proxy_next_upstream` duplicating slow AI `POST` billing |

Suppress justified lines deterministically with `// burnguard-ignore-next-line BG001` or `// burnguard-ignore-file BG007`.

<details>
<summary><b>⚙️ GitHub Actions CI + SARIF Code Scanning example</b></summary>

```yaml
- name: Audit AI endpoints for cost-drain risks
  run: npx burnguard scan . --format sarif --out burnguard.sarif --fail-on high

- name: Upload SARIF to GitHub Security
  uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: burnguard.sarif
```

</details>

---

## 🧩 Drop-In Middleware

Protect Express, Connect, or Node HTTP routes in 5 lines with zero external dependencies:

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

app.post('/api/chat', createHttpGuardMiddleware(limiter), async (req, res) => {
  // req.body.model is allowlisted and req.body.max_tokens is already clamped!
});
```

### Offline Model Cost Estimator (`burnguard pricing`)

```bash
node dist/cli.js pricing gpt-4o-mini --input-tokens 4000 --output-tokens 2048
```

```json
{
  "model": "gpt-4o-mini",
  "provider": "openai",
  "tier": "economy",
  "inputUsdPer1M": 0.15,
  "outputUsdPer1M": 0.6,
  "sampleTokens": { "input": 4000, "output": 2048 },
  "sampleCostUsd": 0.001829,
  "tenRequestBurstUsd": 0.01829
}
```

---

## 🤖 AI Coding Agent Skill

BurnGuard includes a ready-to-use **[`SKILL.md`](./SKILL.md)** following the open Agent Skills specification for **Claude Code**, **Cursor**, and **Antigravity**. When agents scaffold new AI routes or gateways, `SKILL.md` enforces `burnguard scan` + `burnguard probe` verification before shipping.

---

## 🏗️ Architecture

| Module | Responsibility |
| :--- | :--- |
| [`src/pricing.ts`](./src/pricing.ts) | Offline model pricing catalog, dated snapshot alias resolver, BPE-calibrated token estimator, integer micro-USD math |
| [`src/scanner.ts`](./src/scanner.ts) | TypeScript Compiler API AST scanner + Python & Nginx analyzers + inline suppressions & hourly exposure math |
| [`src/limiter.ts`](./src/limiter.ts) | Reservation-before-dispatch dual-window ledger (`RPM`, `TPM`, Hr/Day USD, global circuit breaker, concurrency, loop dedup) + HTTP middleware |
| [`src/proxy.ts`](./src/proxy.ts) | Zero-dependency HTTP/SSE reverse proxy with body caps, `max_tokens` clamping, streaming `usage` extraction & abort propagation |
| [`src/probe.ts`](./src/probe.ts) | 7-scenario HTTP/SSE attack probe + offline side-by-side `demo` harness |
| [`src/reporter.ts`](./src/reporter.ts) & [`src/cli.ts`](./src/cli.ts) | Pretty, JSON, Markdown, and SARIF 2.1.0 formatters + CLI entrypoint |

---

## 📄 License

MIT License — Copyright (c) 2026 [md1qamar](./LICENSE).
