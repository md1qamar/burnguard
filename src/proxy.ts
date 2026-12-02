import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { BurnGuardLimiter } from './limiter.js';
import { estimateTokens, microUsdToUsd } from './pricing.js';
import type { BudgetPolicy } from './types.js';

export interface BurnGuardProxyOptions {
  upstreamUrl: string;
  port?: number;
  host?: string;
  policy?: Partial<BudgetPolicy>;
  limiter?: BurnGuardLimiter;
  maxBodyBytes?: number;
  upstreamTimeoutMs?: number;
  upstreamHeaders?: Record<string, string>;
}

export interface RunningBurnGuardProxy {
  server: http.Server;
  url: string;
  port: number;
  limiter: BurnGuardLimiter;
  close: () => Promise<void>;
}

function readRequestBody(req: http.IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers['content-length']);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      reject(Object.assign(new Error(`Request body exceeds ${maxBytes} bytes`), { statusCode: 413 }));
      return;
    }

    const chunks: Buffer[] = [];
    let total = 0;
    let rejected = false;
    req.on('data', (chunk: Buffer) => {
      if (rejected) return;
      total += chunk.length;
      if (total > maxBytes) {
        rejected = true;
        req.pause();
        reject(Object.assign(new Error(`Request body exceeds ${maxBytes} bytes`), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!rejected) resolve(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      if (!rejected) reject(err);
    });
  });
}

function extractTenantId(req: http.IncomingMessage): string {
  const explicitTenant = req.headers['x-tenant-id'];
  if (typeof explicitTenant === 'string' && explicitTenant.trim()) {
    return explicitTenant.trim();
  }
  const apiKeyHeader = req.headers['x-api-key'] ?? req.headers.authorization;
  if (typeof apiKeyHeader === 'string' && apiKeyHeader.trim()) {
    const hash = crypto.createHash('sha256').update(apiKeyHeader.trim()).digest('hex').slice(0, 12);
    return `key_${hash}`;
  }
  return req.socket.remoteAddress || 'anonymous';
}

function extractUsageFromObject(
  data: Record<string, unknown>,
  fallbackInputTokens: number,
): { inputTokens: number; outputTokens: number } | null {
  const usage = data.usage;
  if (!usage || typeof usage !== 'object') return null;
  const u = usage as Record<string, unknown>;
  const inputTokens =
    typeof u.prompt_tokens === 'number'
      ? u.prompt_tokens
      : typeof u.input_tokens === 'number'
        ? u.input_tokens
        : fallbackInputTokens;
  const outputTokens =
    typeof u.completion_tokens === 'number'
      ? u.completion_tokens
      : typeof u.output_tokens === 'number'
        ? u.output_tokens
        : 0;
  return { inputTokens, outputTokens };
}

function parseSseUsageLine(
  line: string,
  state: { inputTokens: number; outputTokens: number; seenUsage: boolean; streamedTextChars: number },
): void {
  const trimmed = line.trim();
  if (!trimmed.startsWith('data:')) return;
  const payload = trimmed.slice(5).trim();
  if (!payload || payload === '[DONE]') return;

  try {
    const obj = JSON.parse(payload) as Record<string, unknown>;
    const usage = extractUsageFromObject(obj, state.inputTokens);
    if (usage) {
      state.inputTokens = usage.inputTokens;
      state.outputTokens = usage.outputTokens;
      state.seenUsage = true;
    }

    // Anthropic message_start carries message.usage.input_tokens
    if (obj.type === 'message_start' && obj.message && typeof obj.message === 'object') {
      const msg = obj.message as Record<string, unknown>;
      const msgUsage = extractUsageFromObject(msg, state.inputTokens);
      if (msgUsage) {
        state.inputTokens = msgUsage.inputTokens;
      }
    }

    // Fallback token counting from OpenAI / Anthropic delta text if stream aborts before usage chunk
    if (Array.isArray(obj.choices)) {
      for (const c of obj.choices) {
        if (c && typeof c === 'object') {
          const delta = (c as Record<string, unknown>).delta;
          if (delta && typeof delta === 'object') {
            const content = (delta as Record<string, unknown>).content;
            if (typeof content === 'string') {
              state.streamedTextChars += content.length;
            }
          }
        }
      }
    }
    if (obj.delta && typeof obj.delta === 'object') {
      const text = (obj.delta as Record<string, unknown>).text;
      if (typeof text === 'string') {
        state.streamedTextChars += text.length;
      }
    }
  } catch {
    // Ignore malformed SSE comment/partial event frames.
  }
}

/**
 * Starts a zero-dependency local HTTP/SSE cost-guard reverse proxy for AI endpoints.
 */
export async function startBurnGuardProxy(
  options: BurnGuardProxyOptions,
): Promise<RunningBurnGuardProxy> {
  const limiter = options.limiter ?? new BurnGuardLimiter({ policy: options.policy });
  const maxBodyBytes = options.maxBodyBytes ?? 2 * 1024 * 1024;
  const upstreamTimeoutMs = options.upstreamTimeoutMs ?? 60_000;
  const upstreamBase = options.upstreamUrl.replace(/\/+$/, '');

  const server = http.createServer(async (req, res) => {
    const urlPath = (req.url || '/').split('?')[0];

    if (req.method === 'GET' && urlPath === '/__burnguard/health') {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ ok: true, policy: limiter.getPolicy() }));
      return;
    }

    if (req.method === 'GET' && urlPath === '/__burnguard/metrics') {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(limiter.getSnapshot(), null, 2));
      return;
    }

    if (req.method !== 'POST') {
      res.statusCode = 405;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: { code: 'METHOD_NOT_ALLOWED', message: 'Only POST AI requests and /__burnguard/* GET endpoints are supported.' } }));
      return;
    }

    let rawBody: Buffer;
    try {
      rawBody = await readRequestBody(req, maxBodyBytes);
    } catch (err) {
      const status = (err as { statusCode?: number }).statusCode ?? 400;
      res.statusCode = status;
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Connection', 'close');
      res.end(JSON.stringify({ error: { code: 'PAYLOAD_ERROR', message: (err as Error).message } }), () => {
        if (!req.destroyed) req.destroy();
      });
      return;
    }

    let payload: Record<string, unknown>;
    try {
      payload = JSON.parse(rawBody.toString('utf8')) as Record<string, unknown>;
    } catch {
      res.statusCode = 400;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: { code: 'INVALID_JSON', message: 'Request body must be valid JSON.' } }));
      return;
    }

    const tenantId = extractTenantId(req);
    const rawMax =
      payload.max_tokens ?? payload.max_completion_tokens ?? payload.maxOutputTokens;
    const requestedMaxTokens =
      typeof rawMax === 'number' && Number.isFinite(rawMax) ? rawMax : undefined;

    const decision = limiter.reserve({
      tenantId,
      model: typeof payload.model === 'string' ? payload.model : undefined,
      messages: Array.isArray(payload.messages) ? payload.messages : undefined,
      prompt: typeof payload.prompt === 'string' ? payload.prompt : undefined,
      input: payload.input,
      maxTokens: requestedMaxTokens,
      stream: Boolean(payload.stream),
    });

    res.setHeader('X-BurnGuard-Status', decision.allowed ? 'allowed' : 'blocked');
    res.setHeader('X-RateLimit-Remaining-Tokens', String(decision.remaining.tenantTpm));
    res.setHeader(
      'X-RateLimit-Budget-Remaining-Usd',
      String(microUsdToUsd(decision.remaining.tenantDailyMicroUsd)),
    );

    if (!decision.allowed || !decision.reservation) {
      if (decision.code) {
        res.setHeader('X-BurnGuard-Block-Code', decision.code);
      }
      if (decision.retryAfterSeconds) {
        res.setHeader('Retry-After', String(decision.retryAfterSeconds));
      }
      res.statusCode = decision.httpStatus;
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          error: {
            code: decision.code,
            message: decision.reason,
            type: 'burnguard_budget_error',
          },
        }),
      );
      return;
    }

    const reservationId = decision.reservation.id;
    const sanitizedPayload: Record<string, unknown> = {
      ...payload,
      model: decision.effectiveModel,
      max_tokens: decision.clampedMaxTokens,
    };
    if ('max_completion_tokens' in sanitizedPayload) {
      sanitizedPayload.max_completion_tokens = decision.clampedMaxTokens;
    }
    if ('maxOutputTokens' in sanitizedPayload) {
      sanitizedPayload.maxOutputTokens = decision.clampedMaxTokens;
    }
    if (sanitizedPayload.stream === true && sanitizedPayload.stream_options === undefined) {
      sanitizedPayload.stream_options = { include_usage: true };
    }

    const abortController = new AbortController();
    const timeoutId = setTimeout(() => {
      abortController.abort('upstream-timeout');
    }, upstreamTimeoutMs);

    let clientAborted = false;
    const onClientClose = (): void => {
      if (!res.writableFinished && !res.writableEnded) {
        clientAborted = true;
        abortController.abort('client-disconnected');
      }
    };
    res.once('close', onClientClose);

    try {
      const forwardHeaders: Record<string, string> = {
        'content-type': 'application/json',
        ...(options.upstreamHeaders ?? {}),
      };
      if (typeof req.headers.authorization === 'string') {
        forwardHeaders.authorization = req.headers.authorization;
      }
      if (typeof req.headers['x-api-key'] === 'string') {
        forwardHeaders['x-api-key'] = req.headers['x-api-key'];
      }

      const targetUrl = `${upstreamBase}${req.url || '/v1/chat/completions'}`;
      const upstreamRes = await fetch(targetUrl, {
        method: 'POST',
        headers: forwardHeaders,
        body: JSON.stringify(sanitizedPayload),
        signal: abortController.signal,
      });

      const contentType = upstreamRes.headers.get('content-type') || 'application/json';
      res.statusCode = upstreamRes.status;
      res.setHeader('Content-Type', contentType);
      res.setHeader('X-BurnGuard-Clamped-Max-Tokens', String(decision.clampedMaxTokens));

      if (contentType.includes('text/event-stream') && upstreamRes.body) {
        const sseState = {
          inputTokens: decision.estimatedInputTokens,
          outputTokens: 0,
          seenUsage: false,
          streamedTextChars: 0,
        };
        const decoder = new TextDecoder();
        let buffer = '';
        const reader = upstreamRes.body.getReader();

        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            const textChunk = decoder.decode(value, { stream: true });
            buffer += textChunk;
            const lines = buffer.split(/\r?\n/);
            buffer = lines.pop() ?? '';
            for (const line of lines) {
              parseSseUsageLine(line, sseState);
            }
            if (!res.destroyed && !res.writableEnded) {
              res.write(value);
            }
          }
          if (buffer.trim()) {
            parseSseUsageLine(buffer, sseState);
          }
        } catch (streamErr) {
          await reader.cancel().catch(() => {});
          if (!clientAborted) {
            throw streamErr;
          }
        } finally {
          reader.releaseLock();
        }

        if (!res.writableEnded) {
          res.end();
        }

        const finalOutput = sseState.seenUsage
          ? sseState.outputTokens
          : estimateTokens('a'.repeat(sseState.streamedTextChars));
        limiter.settle(reservationId, {
          actualInputTokens: sseState.inputTokens,
          actualOutputTokens: finalOutput,
          aborted: clientAborted,
        });
      } else {
        const text = await upstreamRes.text();
        let settled = false;
        try {
          const parsed = JSON.parse(text) as Record<string, unknown>;
          const usage = extractUsageFromObject(parsed, decision.estimatedInputTokens);
          if (usage) {
            limiter.settle(reservationId, {
              actualInputTokens: usage.inputTokens,
              actualOutputTokens: usage.outputTokens,
            });
            settled = true;
          }
        } catch {
          // Non-JSON upstream error payload
        }
        if (!settled) {
          limiter.settle(reservationId, {
            actualInputTokens: upstreamRes.ok ? decision.estimatedInputTokens : 0,
            actualOutputTokens: 0,
            aborted: !upstreamRes.ok,
          });
        }
        if (!res.writableEnded) {
          res.end(text);
        }
      }
    } catch (err) {
      limiter.settle(reservationId, { aborted: true });
      if (!res.headersSent) {
        res.statusCode = clientAborted ? 499 : 502;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            error: {
              code: clientAborted ? 'CLIENT_ABORTED' : 'UPSTREAM_ERROR',
              message: (err as Error).message || 'Upstream request failed.',
            },
          }),
        );
      } else if (!res.writableEnded) {
        res.end();
      }
    } finally {
      clearTimeout(timeoutId);
      res.off('close', onClientClose);
    }
  });

  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 0;

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  const boundUrl = `http://${host}:${addr.port}`;

  return {
    server,
    url: boundUrl,
    port: addr.port,
    limiter,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
        server.closeIdleConnections?.();
      }),
  };
}
