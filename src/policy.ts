import fs from 'node:fs';
import path from 'node:path';
import type { BudgetPolicy } from './types.js';

export const DEFAULT_POLICY: BudgetPolicy = {
  version: 1,
  allowedModels: [
    'gpt-4o-mini',
    'gpt-4.1-mini',
    'gpt-4.1-nano',
    'claude-3-5-haiku',
    'gemini-2.5-flash',
    'deepseek-chat',
    'local-llama',
  ],
  defaultModel: 'gpt-4o-mini',
  maxInputTokens: 16_000,
  maxOutputTokens: 2_048,
  maxMessages: 40,
  tenantRequestsPerMinute: 30,
  tenantTokensPerMinute: 40_000,
  tenantHourlyUsdCap: 2.0,
  tenantDailyUsdCap: 10.0,
  globalDailyUsdCap: 50.0,
  maxConcurrentRequestsPerTenant: 3,
  loopWindowMs: 15_000,
  maxDuplicatePromptsInWindow: 3,
  rejectExcessiveMaxTokens: true,
  blockRequestOnlyLimiters: true,
};

export function mergePolicy(partial?: Partial<BudgetPolicy>): BudgetPolicy {
  if (!partial) {
    return { ...DEFAULT_POLICY, allowedModels: [...DEFAULT_POLICY.allowedModels] };
  }

  return {
    version: 1,
    allowedModels:
      Array.isArray(partial.allowedModels) && partial.allowedModels.length > 0
        ? partial.allowedModels.map((m) => String(m).trim().toLowerCase()).filter(Boolean)
        : [...DEFAULT_POLICY.allowedModels],
    defaultModel: partial.defaultModel
      ? String(partial.defaultModel).trim().toLowerCase()
      : DEFAULT_POLICY.defaultModel,
    maxInputTokens: positiveInt(partial.maxInputTokens, DEFAULT_POLICY.maxInputTokens),
    maxOutputTokens: positiveInt(partial.maxOutputTokens, DEFAULT_POLICY.maxOutputTokens),
    maxMessages: positiveInt(partial.maxMessages, DEFAULT_POLICY.maxMessages),
    tenantRequestsPerMinute: positiveInt(
      partial.tenantRequestsPerMinute,
      DEFAULT_POLICY.tenantRequestsPerMinute,
    ),
    tenantTokensPerMinute: positiveInt(
      partial.tenantTokensPerMinute,
      DEFAULT_POLICY.tenantTokensPerMinute,
    ),
    tenantHourlyUsdCap: nonNegativeNum(
      partial.tenantHourlyUsdCap,
      DEFAULT_POLICY.tenantHourlyUsdCap,
    ),
    tenantDailyUsdCap: nonNegativeNum(
      partial.tenantDailyUsdCap,
      DEFAULT_POLICY.tenantDailyUsdCap,
    ),
    globalDailyUsdCap: nonNegativeNum(
      partial.globalDailyUsdCap,
      DEFAULT_POLICY.globalDailyUsdCap,
    ),
    maxConcurrentRequestsPerTenant: positiveInt(
      partial.maxConcurrentRequestsPerTenant,
      DEFAULT_POLICY.maxConcurrentRequestsPerTenant,
    ),
    loopWindowMs: positiveInt(partial.loopWindowMs, DEFAULT_POLICY.loopWindowMs),
    maxDuplicatePromptsInWindow: positiveInt(
      partial.maxDuplicatePromptsInWindow,
      DEFAULT_POLICY.maxDuplicatePromptsInWindow,
    ),
    rejectExcessiveMaxTokens:
      typeof partial.rejectExcessiveMaxTokens === 'boolean'
        ? partial.rejectExcessiveMaxTokens
        : DEFAULT_POLICY.rejectExcessiveMaxTokens,
    blockRequestOnlyLimiters:
      typeof partial.blockRequestOnlyLimiters === 'boolean'
        ? partial.blockRequestOnlyLimiters
        : DEFAULT_POLICY.blockRequestOnlyLimiters,
  };
}

function positiveInt(value: unknown, fallback: number): number {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    return Math.floor(value);
  }
  return fallback;
}

function nonNegativeNum(value: unknown, fallback: number): number {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    return value;
  }
  return fallback;
}

export function loadPolicyFile(filePath: string): BudgetPolicy {
  const resolved = path.resolve(filePath);
  const raw = fs.readFileSync(resolved, 'utf8');
  const parsed = JSON.parse(raw) as Partial<BudgetPolicy>;
  return mergePolicy(parsed);
}

export function writeDefaultPolicyFile(outPath: string, overrides?: Partial<BudgetPolicy>): string {
  const resolved = path.resolve(outPath);
  const policy = mergePolicy(overrides);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, JSON.stringify(policy, null, 2) + '\n', 'utf8');
  return resolved;
}
