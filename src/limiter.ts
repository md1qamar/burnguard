import crypto from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { DEFAULT_POLICY, mergePolicy } from './policy.js';
import {
  calculateCostMicroUsd,
  estimateRequestInputTokens,
  resolveModelSpec,
  usdToMicroUsd,
} from './pricing.js';
import type {
  BlockReasonCode,
  BudgetPolicy,
  GuardRequestInput,
  LedgerSnapshot,
  ModelSpec,
  QuotaDecision,
  QuotaReservation,
  SettlementInput,
} from './types.js';

const ONE_MINUTE_MS = 60_000;
const ONE_HOUR_MS = 3_600_000;
const ONE_DAY_MS = 86_400_000;

interface UsageEntry {
  id: string;
  tenantId: string;
  model: string;
  timestamp: number;
  tokens: number;
  microUsd: number;
  settled: boolean;
}

interface TenantState {
  entries: UsageEntry[];
  activeConcurrent: number;
  promptHashes: Array<{ hash: string; timestamp: number }>;
}

export interface BurnGuardLimiterOptions {
  policy?: Partial<BudgetPolicy>;
  customModels?: ModelSpec[];
  now?: () => number;
}

function isModelAllowed(requested: string, allowedModels: readonly string[]): boolean {
  const norm = requested.trim().toLowerCase();
  if (!norm) return false;
  const stripped = norm
    .replace(/-\d{8}$/, '')
    .replace(/-\d{4}-\d{2}-\d{2}$/, '')
    .replace(/:latest$/, '');

  return allowedModels.some((allowed) => {
    const a = allowed.trim().toLowerCase();
    return a === '*' || a === norm || a === stripped;
  });
}

function hashPromptPayload(model: string, req: GuardRequestInput): string {
  const canonical = JSON.stringify({
    model,
    messages: req.messages ?? null,
    prompt: req.prompt ?? null,
    input: req.input ?? null,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 24);
}

/**
 * Deterministic token-bucket + sliding-window USD budget guard.
 * Reserves worst-case input + max_tokens cost before upstream dispatch and
 * reconciles actual token usage once responses or SSE streams finish.
 */
export class BurnGuardLimiter {
  private readonly policy: BudgetPolicy;
  private readonly customModels: readonly ModelSpec[];
  private readonly now: () => number;
  private readonly tenants = new Map<string, TenantState>();
  private readonly globalEntries: UsageEntry[] = [];
  private readonly activeReservations = new Map<string, UsageEntry>();
  private readonly blockedByCode: Partial<Record<BlockReasonCode, number>> = {};
  private totalAllowedRequests = 0;
  private totalBlockedRequests = 0;
  private savedWorstCaseMicroUsd = 0;
  private sequence = 0;

  constructor(options: BurnGuardLimiterOptions = {}) {
    this.policy = mergePolicy(options.policy ?? DEFAULT_POLICY);
    this.customModels = options.customModels ?? [];
    this.now = options.now ?? (() => Date.now());
  }

  public getPolicy(): BudgetPolicy {
    return { ...this.policy, allowedModels: [...this.policy.allowedModels] };
  }

  private getTenantState(tenantId: string): TenantState {
    let state = this.tenants.get(tenantId);
    if (!state) {
      state = { entries: [], activeConcurrent: 0, promptHashes: [] };
      this.tenants.set(tenantId, state);
    }
    return state;
  }

  private prune(ts: number): void {
    const dayCutoff = ts - ONE_DAY_MS;
    const loopCutoff = ts - this.policy.loopWindowMs;

    while (this.globalEntries.length > 0 && this.globalEntries[0].timestamp <= dayCutoff) {
      this.globalEntries.shift();
    }

    for (const state of this.tenants.values()) {
      while (state.entries.length > 0 && state.entries[0].timestamp <= dayCutoff) {
        state.entries.shift();
      }
      while (state.promptHashes.length > 0 && state.promptHashes[0].timestamp <= loopCutoff) {
        state.promptHashes.shift();
      }
    }
  }

  private summarizeTenant(state: TenantState, ts: number): {
    rpmUsed: number;
    tpmUsed: number;
    hourlyMicroUsd: number;
    dailyMicroUsd: number;
  } {
    const minCutoff = ts - ONE_MINUTE_MS;
    const hourCutoff = ts - ONE_HOUR_MS;
    let rpmUsed = 0;
    let tpmUsed = 0;
    let hourlyMicroUsd = 0;
    let dailyMicroUsd = 0;

    for (const entry of state.entries) {
      dailyMicroUsd += entry.microUsd;
      if (entry.timestamp > hourCutoff) {
        hourlyMicroUsd += entry.microUsd;
      }
      if (entry.timestamp > minCutoff) {
        rpmUsed++;
        tpmUsed += entry.tokens;
      }
    }

    return { rpmUsed, tpmUsed, hourlyMicroUsd, dailyMicroUsd };
  }

  private sumGlobalDailyMicroUsd(): number {
    let total = 0;
    for (const entry of this.globalEntries) {
      total += entry.microUsd;
    }
    return total;
  }

  private reject(
    ts: number,
    tenantId: string,
    effectiveModel: string,
    clampedMaxTokens: number,
    estimatedInputTokens: number,
    worstCaseMicroUsd: number,
    httpStatus: number,
    code: BlockReasonCode,
    reason: string,
    retryAfterSeconds?: number,
  ): QuotaDecision {
    this.totalBlockedRequests++;
    this.blockedByCode[code] = (this.blockedByCode[code] ?? 0) + 1;
    this.savedWorstCaseMicroUsd += worstCaseMicroUsd;

    const state = this.getTenantState(tenantId);
    const tSum = this.summarizeTenant(state, ts);
    const globalDailyMicroUsd = this.sumGlobalDailyMicroUsd();

    return {
      allowed: false,
      httpStatus,
      code,
      reason,
      retryAfterSeconds,
      effectiveModel,
      clampedMaxTokens,
      estimatedInputTokens,
      worstCaseMicroUsd,
      remaining: {
        tenantRpm: Math.max(0, this.policy.tenantRequestsPerMinute - tSum.rpmUsed),
        tenantTpm: Math.max(0, this.policy.tenantTokensPerMinute - tSum.tpmUsed),
        tenantDailyMicroUsd: Math.max(
          0,
          usdToMicroUsd(this.policy.tenantDailyUsdCap) - tSum.dailyMicroUsd,
        ),
        globalDailyMicroUsd: Math.max(
          0,
          usdToMicroUsd(this.policy.globalDailyUsdCap) - globalDailyMicroUsd,
        ),
        concurrentSlots: Math.max(
          0,
          this.policy.maxConcurrentRequestsPerTenant - state.activeConcurrent,
        ),
      },
    };
  }

  /**
   * Evaluates policy, limits, and budget caps and atomically reserves worst-case tokens & spend.
   */
  public reserve(req: GuardRequestInput): QuotaDecision {
    const ts = this.now();
    this.prune(ts);

    const tenantId = (req.tenantId || 'anonymous').trim() || 'anonymous';
    const effectiveModel = (req.model || this.policy.defaultModel).trim().toLowerCase();
    const spec = resolveModelSpec(effectiveModel, this.customModels);

    const estimatedInputTokens = estimateRequestInputTokens({
      messages: req.messages,
      prompt: req.prompt,
      input: req.input,
    });

    const requestedMaxTokens =
      typeof req.maxTokens === 'number' && Number.isFinite(req.maxTokens)
        ? Math.floor(req.maxTokens)
        : undefined;

    const modelCeiling = Math.min(this.policy.maxOutputTokens, spec.maxOutputTokens);
    const clampedMaxTokens =
      requestedMaxTokens !== undefined && requestedMaxTokens > 0
        ? Math.min(requestedMaxTokens, modelCeiling)
        : modelCeiling;

    const worstCaseMicroUsd = calculateCostMicroUsd(
      effectiveModel,
      estimatedInputTokens,
      requestedMaxTokens && requestedMaxTokens > 0 ? requestedMaxTokens : clampedMaxTokens,
      this.customModels,
    );
    const reservedMicroUsd = calculateCostMicroUsd(
      effectiveModel,
      estimatedInputTokens,
      clampedMaxTokens,
      this.customModels,
    );

    if (!isModelAllowed(effectiveModel, this.policy.allowedModels)) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        worstCaseMicroUsd,
        403,
        'MODEL_NOT_ALLOWED',
        `Model "${effectiveModel}" is not in allowedModels (${this.policy.allowedModels.join(', ')}).`,
      );
    }

    if (Array.isArray(req.messages) && req.messages.length > this.policy.maxMessages) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        worstCaseMicroUsd,
        400,
        'MESSAGES_TOO_MANY',
        `Message count ${req.messages.length} exceeds maxMessages (${this.policy.maxMessages}).`,
      );
    }

    if (estimatedInputTokens > this.policy.maxInputTokens) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        worstCaseMicroUsd,
        413,
        'INPUT_TOO_LARGE',
        `Estimated input tokens (${estimatedInputTokens}) exceeds maxInputTokens (${this.policy.maxInputTokens}).`,
      );
    }

    if (
      requestedMaxTokens !== undefined &&
      (requestedMaxTokens <= 0 ||
        (this.policy.rejectExcessiveMaxTokens && requestedMaxTokens > modelCeiling))
    ) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        worstCaseMicroUsd,
        400,
        'MAX_TOKENS_EXCESSIVE',
        `Requested max_tokens (${requestedMaxTokens}) exceeds policy ceiling (${modelCeiling}).`,
      );
    }

    const state = this.getTenantState(tenantId);

    // Loop storm / identical prompt repetition guard
    const promptHash = hashPromptPayload(effectiveModel, req);
    const dupCount = state.promptHashes.filter((h) => h.hash === promptHash).length;
    if (dupCount >= this.policy.maxDuplicatePromptsInWindow) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        reservedMicroUsd,
        429,
        'LOOP_STORM_DETECTED',
        `Identical prompt repeated ${dupCount + 1} times within ${this.policy.loopWindowMs}ms.`,
        Math.max(1, Math.ceil(this.policy.loopWindowMs / 1000)),
      );
    }

    if (state.activeConcurrent >= this.policy.maxConcurrentRequestsPerTenant) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        reservedMicroUsd,
        429,
        'CONCURRENCY_LIMIT',
        `Tenant "${tenantId}" reached maxConcurrentRequestsPerTenant (${this.policy.maxConcurrentRequestsPerTenant}).`,
        2,
      );
    }

    const tSum = this.summarizeTenant(state, ts);
    const reservedTokens = estimatedInputTokens + clampedMaxTokens;

    if (tSum.rpmUsed + 1 > this.policy.tenantRequestsPerMinute) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        reservedMicroUsd,
        429,
        'TENANT_RPM_LIMIT',
        `Tenant RPM limit (${this.policy.tenantRequestsPerMinute}/min) exceeded.`,
        15,
      );
    }

    if (tSum.tpmUsed + reservedTokens > this.policy.tenantTokensPerMinute) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        reservedMicroUsd,
        429,
        'TENANT_TPM_LIMIT',
        `Tenant TPM budget (${tSum.tpmUsed} + ${reservedTokens} > ${this.policy.tenantTokensPerMinute}/min) exceeded.`,
        30,
      );
    }

    const tenantHourlyCapMicro = usdToMicroUsd(this.policy.tenantHourlyUsdCap);
    if (tSum.hourlyMicroUsd + reservedMicroUsd > tenantHourlyCapMicro) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        reservedMicroUsd,
        429,
        'TENANT_HOURLY_BUDGET',
        `Tenant hourly USD cap ($${this.policy.tenantHourlyUsdCap}) would be exceeded.`,
        60,
      );
    }

    const tenantDailyCapMicro = usdToMicroUsd(this.policy.tenantDailyUsdCap);
    if (tSum.dailyMicroUsd + reservedMicroUsd > tenantDailyCapMicro) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        reservedMicroUsd,
        429,
        'TENANT_DAILY_BUDGET',
        `Tenant daily USD cap ($${this.policy.tenantDailyUsdCap}) would be exceeded.`,
        300,
      );
    }

    const globalDailyMicro = this.sumGlobalDailyMicroUsd();
    const globalDailyCapMicro = usdToMicroUsd(this.policy.globalDailyUsdCap);
    if (globalDailyMicro + reservedMicroUsd > globalDailyCapMicro) {
      return this.reject(
        ts,
        tenantId,
        effectiveModel,
        clampedMaxTokens,
        estimatedInputTokens,
        reservedMicroUsd,
        503,
        'GLOBAL_DAILY_BUDGET',
        `Global daily circuit breaker ($${this.policy.globalDailyUsdCap}) tripped.`,
        600,
      );
    }

    const id = `res_${++this.sequence}_${ts}`;
    const entry: UsageEntry = {
      id,
      tenantId,
      model: effectiveModel,
      timestamp: ts,
      tokens: reservedTokens,
      microUsd: reservedMicroUsd,
      settled: false,
    };

    state.entries.push(entry);
    state.activeConcurrent++;
    state.promptHashes.push({ hash: promptHash, timestamp: ts });
    this.globalEntries.push(entry);
    this.activeReservations.set(id, entry);
    this.totalAllowedRequests++;

    const reservation: QuotaReservation = {
      id,
      tenantId,
      model: effectiveModel,
      estimatedInputTokens,
      clampedMaxTokens,
      reservedTokens,
      reservedMicroUsd,
      createdAt: ts,
      settled: false,
    };

    return {
      allowed: true,
      httpStatus: 200,
      effectiveModel,
      clampedMaxTokens,
      estimatedInputTokens,
      worstCaseMicroUsd: reservedMicroUsd,
      reservation,
      remaining: {
        tenantRpm: Math.max(0, this.policy.tenantRequestsPerMinute - (tSum.rpmUsed + 1)),
        tenantTpm: Math.max(
          0,
          this.policy.tenantTokensPerMinute - (tSum.tpmUsed + reservedTokens),
        ),
        tenantDailyMicroUsd: Math.max(
          0,
          tenantDailyCapMicro - (tSum.dailyMicroUsd + reservedMicroUsd),
        ),
        globalDailyMicroUsd: Math.max(
          0,
          globalDailyCapMicro - (globalDailyMicro + reservedMicroUsd),
        ),
        concurrentSlots: Math.max(
          0,
          this.policy.maxConcurrentRequestsPerTenant - state.activeConcurrent,
        ),
      },
    };
  }

  /**
   * Reconciles a reservation with actual token consumption and releases the concurrency slot.
   * Safe to call multiple times (idempotent).
   */
  public settle(reservationId: string, actual: SettlementInput = {}): void {
    const entry = this.activeReservations.get(reservationId);
    if (!entry || entry.settled) {
      return;
    }

    entry.settled = true;
    this.activeReservations.delete(reservationId);

    const state = this.tenants.get(entry.tenantId);
    if (state && state.activeConcurrent > 0) {
      state.activeConcurrent--;
    }

    if (
      actual.actualInputTokens !== undefined ||
      actual.actualOutputTokens !== undefined
    ) {
      const inputTokens = Math.max(0, Math.floor(actual.actualInputTokens ?? 0));
      const outputTokens = Math.max(0, Math.floor(actual.actualOutputTokens ?? 0));
      entry.tokens = inputTokens + outputTokens;
      entry.microUsd = calculateCostMicroUsd(
        entry.model,
        inputTokens,
        outputTokens,
        this.customModels,
      );
    } else if (actual.aborted) {
      // Upstream aborted before completing full max_tokens: keep input estimate, zero ungenerated output.
      const spec = resolveModelSpec(entry.model, this.customModels);
      const conservativeTokens = Math.min(entry.tokens, Math.ceil(entry.tokens * 0.25));
      entry.tokens = conservativeTokens;
      entry.microUsd = calculateCostMicroUsd(
        spec.id,
        conservativeTokens,
        0,
        this.customModels,
      );
    }
  }

  public getSnapshot(): LedgerSnapshot {
    const ts = this.now();
    this.prune(ts);

    const tenants: LedgerSnapshot['tenants'] = [];
    for (const [tenantId, state] of this.tenants.entries()) {
      const sum = this.summarizeTenant(state, ts);
      if (sum.dailyMicroUsd > 0 || state.activeConcurrent > 0 || sum.rpmUsed > 0) {
        tenants.push({
          tenantId,
          rpmUsed: sum.rpmUsed,
          tpmUsed: sum.tpmUsed,
          hourlySpendMicroUsd: sum.hourlyMicroUsd,
          dailySpendMicroUsd: sum.dailyMicroUsd,
          activeConcurrent: state.activeConcurrent,
        });
      }
    }

    return {
      now: ts,
      globalDailySpendMicroUsd: this.sumGlobalDailyMicroUsd(),
      globalDailyCapMicroUsd: usdToMicroUsd(this.policy.globalDailyUsdCap),
      totalAllowedRequests: this.totalAllowedRequests,
      totalBlockedRequests: this.totalBlockedRequests,
      savedWorstCaseMicroUsd: this.savedWorstCaseMicroUsd,
      blockedByCode: { ...this.blockedByCode },
      activeReservations: this.activeReservations.size,
      tenants,
    };
  }
}

/**
 * Zero-dependency Express / Connect / Node HTTP middleware helper for AI routes.
 */
export function createHttpGuardMiddleware(
  limiter: BurnGuardLimiter,
  options: {
    getTenantId?: (req: IncomingMessage) => string;
  } = {},
) {
  return function burnGuardMiddleware(
    req: IncomingMessage & { body?: Record<string, unknown>; burnguard?: QuotaDecision },
    res: ServerResponse,
    next: (err?: unknown) => void,
  ): void {
    const body = req.body ?? {};
    const tenantId = options.getTenantId
      ? options.getTenantId(req)
      : String(req.headers['x-tenant-id'] || req.socket.remoteAddress || 'anonymous');

    const rawMax = body.max_tokens ?? body.max_completion_tokens ?? body.maxOutputTokens;
    const decision = limiter.reserve({
      tenantId,
      model: typeof body.model === 'string' ? body.model : undefined,
      messages: Array.isArray(body.messages) ? body.messages : undefined,
      prompt: typeof body.prompt === 'string' ? body.prompt : undefined,
      input: body.input,
      maxTokens: typeof rawMax === 'number' ? rawMax : undefined,
      stream: Boolean(body.stream),
    });

    res.setHeader('X-BurnGuard-Status', decision.allowed ? 'allowed' : 'blocked');
    res.setHeader('X-RateLimit-Remaining-Tokens', String(decision.remaining.tenantTpm));

    if (!decision.allowed) {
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

    req.burnguard = decision;
    if (req.body && typeof req.body === 'object') {
      req.body.max_tokens = decision.clampedMaxTokens;
      req.body.model = decision.effectiveModel;
    }

    res.once('close', () => {
      if (decision.reservation) {
        limiter.settle(decision.reservation.id, { aborted: !res.writableEnded });
      }
    });

    next();
  };
}
