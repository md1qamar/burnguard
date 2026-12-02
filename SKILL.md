---
name: burnguard
description: Audit AI endpoints and LLM routes for cost-drain vulnerabilities (RPM-only rate limiting, unbounded max_tokens, model escalation, context bombs, missing SSE abort propagation, runaway agent loops), run the 10-request budget-drain probe, or enforce token/USD limits with BurnGuardLimiter and burnguard proxy.
---

# burnguard — AI Endpoint Cost-Drain Guard & Probe

Use `burnguard` before shipping any backend route, Next.js API handler, FastAPI/Flask service, or reverse proxy that invokes an LLM or AI gateway.

## Mandatory Agent Workflow

1. **Audit AI routes statically before merging**:
   ```bash
   npx burnguard scan . --format pretty --fail-on high
   npx burnguard scan . --format sarif --out burnguard.sarif
   ```
   Fix every `critical` or `high` finding (`BG001`–`BG006`), especially:
   - **`BG001`**: Missing or unclamped `max_tokens` / `maxOutputTokens`
   - **`BG002`**: Request-count-only (`express-rate-limit`, `limit_req`) limiters on LLM endpoints without token/cost budgets
   - **`BG003`**: Client-controlled `model` forwarded without an explicit allowlist
   - **`BG004`**: Unbounded `messages` / `prompt` inputs
   - **`BG005`**: `stream: true` routes missing `AbortController` / `req.on('close')` signal propagation
   - **`BG006`**: Unbounded agent or retry loops around LLM calls

2. **Initialize a repository budget policy**:
   ```bash
   npx burnguard init --out .burnguard.json
   ```

3. **Run the offline 10-request demo or probe a local dev endpoint**:
   ```bash
   npx burnguard demo
   npx burnguard probe http://127.0.0.1:3000/api/chat --model gpt-4o-mini --fail-on-vulnerable
   ```

4. **Protect local gateways (Ollama, vLLM, GoModel, LiteLLM) via reverse proxy**:
   ```bash
   npx burnguard proxy --upstream http://127.0.0.1:11434 --port 8787 --rpm 30 --tpm 40000 --daily-usd 10
   ```

## Hard Rules for Coding Agents

- Never rely solely on request-count rate limiting (`RPM`) for AI endpoints; always reserve worst-case `inputTokens + clampedMaxTokens` against TPM and USD caps via `BurnGuardLimiter`.
- Never spread `...req.body` into an LLM SDK call; explicitly allowlist `model`, bound `messages`, and clamp `max_tokens`.
- Always wire an `AbortController` to client disconnect events on streaming AI responses so aborted clients stop upstream generation.
