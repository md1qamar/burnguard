export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type RuleId =
  | 'BG001'
  | 'BG002'
  | 'BG003'
  | 'BG004'
  | 'BG005'
  | 'BG006'
  | 'BG007'
  | 'BG008';

export type FindingCategory =
  | 'unbounded-output'
  | 'request-only-ratelimit'
  | 'model-escalation'
  | 'context-bomb'
  | 'unpropagated-abort'
  | 'unbounded-loop'
  | 'missing-budget-gate'
  | 'retry-storm';

export interface Finding {
  ruleId: RuleId;
  title: string;
  severity: Severity;
  category: FindingCategory;
  file: string;
  line: number;
  column: number;
  snippet: string;
  message: string;
  remediation: string;
  framework: string;
  estimatedHourlyExposureUsd: number;
}

export interface ScanSummary {
  filesScanned: number;
  aiEndpointsDetected: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  estimatedHourlyExposureUsd: number;
  passed: boolean;
  failOn: Severity | 'none';
}

export interface ScanReport {
  tool: 'burnguard';
  version: string;
  targetDir: string;
  generatedAt: string;
  summary: ScanSummary;
  findings: Finding[];
}

export interface ModelSpec {
  id: string;
  provider: 'openai' | 'anthropic' | 'google' | 'deepseek' | 'local' | 'unknown';
  tier: 'economy' | 'standard' | 'reasoning' | 'frontier' | 'local';
  inputUsdPer1M: number;
  outputUsdPer1M: number;
  maxContextTokens: number;
  maxOutputTokens: number;
}

export interface BudgetPolicy {
  version: 1;
  allowedModels: string[];
  defaultModel: string;
  maxInputTokens: number;
  maxOutputTokens: number;
  maxMessages: number;
  tenantRequestsPerMinute: number;
  tenantTokensPerMinute: number;
  tenantHourlyUsdCap: number;
  tenantDailyUsdCap: number;
  globalDailyUsdCap: number;
  maxConcurrentRequestsPerTenant: number;
  loopWindowMs: number;
  maxDuplicatePromptsInWindow: number;
  rejectExcessiveMaxTokens: boolean;
  blockRequestOnlyLimiters: boolean;
}

export interface GuardRequestInput {
  tenantId: string;
  model?: string;
  messages?: unknown[];
  prompt?: string;
  input?: unknown;
  maxTokens?: number;
  stream?: boolean;
  idempotencyKey?: string;
}

export type BlockReasonCode =
  | 'MODEL_NOT_ALLOWED'
  | 'MESSAGES_TOO_MANY'
  | 'INPUT_TOO_LARGE'
  | 'MAX_TOKENS_EXCESSIVE'
  | 'CONCURRENCY_LIMIT'
  | 'LOOP_STORM_DETECTED'
  | 'TENANT_RPM_LIMIT'
  | 'TENANT_TPM_LIMIT'
  | 'TENANT_HOURLY_BUDGET'
  | 'TENANT_DAILY_BUDGET'
  | 'GLOBAL_DAILY_BUDGET';

export interface QuotaReservation {
  id: string;
  tenantId: string;
  model: string;
  estimatedInputTokens: number;
  clampedMaxTokens: number;
  reservedTokens: number;
  reservedMicroUsd: number;
  createdAt: number;
  settled: boolean;
}

export interface QuotaDecision {
  allowed: boolean;
  httpStatus: number;
  code?: BlockReasonCode;
  reason?: string;
  retryAfterSeconds?: number;
  effectiveModel: string;
  clampedMaxTokens: number;
  estimatedInputTokens: number;
  worstCaseMicroUsd: number;
  reservation?: QuotaReservation;
  remaining: {
    tenantRpm: number;
    tenantTpm: number;
    tenantDailyMicroUsd: number;
    globalDailyMicroUsd: number;
    concurrentSlots: number;
  };
}

export interface SettlementInput {
  actualInputTokens?: number;
  actualOutputTokens?: number;
  aborted?: boolean;
}

export interface LedgerSnapshot {
  now: number;
  globalDailySpendMicroUsd: number;
  globalDailyCapMicroUsd: number;
  totalAllowedRequests: number;
  totalBlockedRequests: number;
  savedWorstCaseMicroUsd: number;
  blockedByCode: Partial<Record<BlockReasonCode, number>>;
  activeReservations: number;
  tenants: Array<{
    tenantId: string;
    rpmUsed: number;
    tpmUsed: number;
    hourlySpendMicroUsd: number;
    dailySpendMicroUsd: number;
    activeConcurrent: number;
  }>;
}

export type ProbeScenarioId =
  | 'ten-request-token-bomb'
  | 'max-tokens-oversize'
  | 'context-window-flood'
  | 'model-escalation'
  | 'sse-disconnect-vampire'
  | 'concurrency-stampede'
  | 'loop-storm-duplicate';

export interface ProbeScenarioResult {
  id: ProbeScenarioId;
  name: string;
  description: string;
  requestsSent: number;
  requestsAllowed: number;
  requestsBlocked: number;
  clampedResponses: number;
  statuses: number[];
  worstCaseExposureUsd: number;
  actualCappedUsd: number;
  protected: boolean;
  evidence: string;
}

export interface ProbeReport {
  tool: 'burnguard';
  targetUrl: string;
  generatedAt: string;
  verdict: 'PROTECTED' | 'AT_RISK' | 'VULNERABLE';
  totalRequests: number;
  totalBlocked: number;
  unmitigated10ReqDrainUsd: number;
  observedExposureUsd: number;
  savingsPercent: number;
  scenarios: ProbeScenarioResult[];
}
