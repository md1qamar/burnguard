import type { ModelSpec } from './types.js';

export const MICRO_USD_PER_USD = 1_000_000;

export const DEFAULT_MODELS: readonly ModelSpec[] = [
  {
    id: 'gpt-4o-mini',
    provider: 'openai',
    tier: 'economy',
    inputUsdPer1M: 0.15,
    outputUsdPer1M: 0.6,
    maxContextTokens: 128_000,
    maxOutputTokens: 16_384,
  },
  {
    id: 'gpt-4.1-mini',
    provider: 'openai',
    tier: 'economy',
    inputUsdPer1M: 0.4,
    outputUsdPer1M: 1.6,
    maxContextTokens: 1_000_000,
    maxOutputTokens: 32_768,
  },
  {
    id: 'gpt-4.1-nano',
    provider: 'openai',
    tier: 'economy',
    inputUsdPer1M: 0.1,
    outputUsdPer1M: 0.4,
    maxContextTokens: 1_000_000,
    maxOutputTokens: 32_768,
  },
  {
    id: 'gpt-4o',
    provider: 'openai',
    tier: 'standard',
    inputUsdPer1M: 2.5,
    outputUsdPer1M: 10.0,
    maxContextTokens: 128_000,
    maxOutputTokens: 16_384,
  },
  {
    id: 'gpt-4.1',
    provider: 'openai',
    tier: 'standard',
    inputUsdPer1M: 2.0,
    outputUsdPer1M: 8.0,
    maxContextTokens: 1_000_000,
    maxOutputTokens: 32_768,
  },
  {
    id: 'o3-mini',
    provider: 'openai',
    tier: 'reasoning',
    inputUsdPer1M: 1.1,
    outputUsdPer1M: 4.4,
    maxContextTokens: 200_000,
    maxOutputTokens: 100_000,
  },
  {
    id: 'o1',
    provider: 'openai',
    tier: 'frontier',
    inputUsdPer1M: 15.0,
    outputUsdPer1M: 60.0,
    maxContextTokens: 200_000,
    maxOutputTokens: 100_000,
  },
  {
    id: 'o1-pro',
    provider: 'openai',
    tier: 'frontier',
    inputUsdPer1M: 150.0,
    outputUsdPer1M: 600.0,
    maxContextTokens: 200_000,
    maxOutputTokens: 100_000,
  },
  {
    id: 'claude-3-5-haiku',
    provider: 'anthropic',
    tier: 'economy',
    inputUsdPer1M: 0.8,
    outputUsdPer1M: 4.0,
    maxContextTokens: 200_000,
    maxOutputTokens: 8_192,
  },
  {
    id: 'claude-sonnet-4-5',
    provider: 'anthropic',
    tier: 'standard',
    inputUsdPer1M: 3.0,
    outputUsdPer1M: 15.0,
    maxContextTokens: 200_000,
    maxOutputTokens: 64_000,
  },
  {
    id: 'claude-opus-4-1',
    provider: 'anthropic',
    tier: 'frontier',
    inputUsdPer1M: 15.0,
    outputUsdPer1M: 75.0,
    maxContextTokens: 200_000,
    maxOutputTokens: 32_000,
  },
  {
    id: 'gemini-2.5-flash',
    provider: 'google',
    tier: 'economy',
    inputUsdPer1M: 0.15,
    outputUsdPer1M: 0.6,
    maxContextTokens: 1_000_000,
    maxOutputTokens: 65_536,
  },
  {
    id: 'gemini-2.5-pro',
    provider: 'google',
    tier: 'standard',
    inputUsdPer1M: 1.25,
    outputUsdPer1M: 10.0,
    maxContextTokens: 1_000_000,
    maxOutputTokens: 65_536,
  },
  {
    id: 'deepseek-chat',
    provider: 'deepseek',
    tier: 'economy',
    inputUsdPer1M: 0.27,
    outputUsdPer1M: 1.1,
    maxContextTokens: 128_000,
    maxOutputTokens: 8_192,
  },
  {
    id: 'deepseek-reasoner',
    provider: 'deepseek',
    tier: 'reasoning',
    inputUsdPer1M: 0.55,
    outputUsdPer1M: 2.19,
    maxContextTokens: 128_000,
    maxOutputTokens: 64_000,
  },
  {
    id: 'local-llama',
    provider: 'local',
    tier: 'local',
    inputUsdPer1M: 0,
    outputUsdPer1M: 0,
    maxContextTokens: 128_000,
    maxOutputTokens: 16_384,
  },
];

const FALLBACK_UNKNOWN_MODEL: ModelSpec = {
  id: 'unknown',
  provider: 'unknown',
  tier: 'standard',
  // Conservative non-zero fallback so unknown models cannot slip past cost guards as $0.
  inputUsdPer1M: 5.0,
  outputUsdPer1M: 20.0,
  maxContextTokens: 128_000,
  maxOutputTokens: 16_384,
};

/**
 * Resolves a model name or dated snapshot alias to a deterministic pricing spec.
 */
export function resolveModelSpec(
  modelId: string | undefined,
  customCatalog: readonly ModelSpec[] = [],
): ModelSpec {
  const normalized = (modelId ?? '').trim().toLowerCase();
  if (!normalized) {
    return DEFAULT_MODELS[0];
  }

  const combined = [...customCatalog, ...DEFAULT_MODELS];
  const exact = combined.find((m) => m.id.toLowerCase() === normalized);
  if (exact) {
    return exact;
  }

  // Strip provider prefixes (e.g., "openai/gpt-4o-mini") and dated snapshots ("-20250929", "-2024-11-20")
  const withoutProvider = normalized.includes('/')
    ? normalized.slice(normalized.lastIndexOf('/') + 1)
    : normalized;
  const withoutDate = withoutProvider
    .replace(/-\d{8}$/, '')
    .replace(/-\d{4}-\d{2}-\d{2}$/, '')
    .replace(/:latest$/, '');

  const aliasExact = combined.find(
    (m) => m.id.toLowerCase() === withoutProvider || m.id.toLowerCase() === withoutDate,
  );
  if (aliasExact) {
    return { ...aliasExact, id: normalized };
  }

  // Match longest known model prefix (e.g., "claude-3-5-haiku-latest")
  const prefixMatch = combined
    .filter((m) => withoutDate.startsWith(m.id.toLowerCase()))
    .sort((a, b) => b.id.length - a.id.length)[0];
  if (prefixMatch) {
    return { ...prefixMatch, id: normalized };
  }

  if (
    normalized.startsWith('ollama/') ||
    normalized.startsWith('llama') ||
    normalized.startsWith('qwen') ||
    normalized.startsWith('mistral-local') ||
    normalized.startsWith('local')
  ) {
    return { ...DEFAULT_MODELS[DEFAULT_MODELS.length - 1], id: normalized };
  }

  return { ...FALLBACK_UNKNOWN_MODEL, id: normalized };
}

/**
 * Estimates BPE token count deterministically without external tokenizer blobs.
 * Accounts for prose density, code/JSON punctuation, and non-ASCII runs.
 */
export function estimateTokens(text: string): number {
  if (!text) return 0;
  let asciiWordChars = 0;
  let punctuationAndBraces = 0;
  let whitespace = 0;
  let nonAscii = 0;

  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code > 127) {
      nonAscii++;
    } else if (code === 32 || code === 9 || code === 10 || code === 13) {
      whitespace++;
    } else if (
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      code === 95
    ) {
      asciiWordChars++;
    } else {
      punctuationAndBraces++;
    }
  }

  // Prose averages ~4 chars/token; dense symbols/JSON split closer to 1.8 chars/token; CJK/emoji ~1.2 tokens/char.
  const estimate =
    asciiWordChars / 4.0 +
    whitespace / 6.0 +
    punctuationAndBraces / 1.8 +
    nonAscii * 1.1;

  return Math.max(1, Math.ceil(estimate));
}

function extractTextFromUnknown(value: unknown): string {
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) {
    return value.map((item) => extractTextFromUnknown(item)).join('\n');
  }
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    if (typeof record.text === 'string') return record.text;
    if (typeof record.content === 'string') return record.content;
    if (Array.isArray(record.content)) return extractTextFromUnknown(record.content);
    if (typeof record.input_text === 'string') return record.input_text;
    try {
      return JSON.stringify(record);
    } catch {
      return '';
    }
  }
  return '';
}

/**
 * Estimates prompt tokens for chat messages, raw prompt, or structured input payloads.
 */
export function estimateRequestInputTokens(payload: {
  messages?: unknown[];
  prompt?: string;
  input?: unknown;
}): number {
  let tokens = 0;
  if (Array.isArray(payload.messages) && payload.messages.length > 0) {
    // 3 priming tokens + 4 framing tokens per message (role + separators)
    tokens += 3;
    for (const msg of payload.messages) {
      tokens += 4 + estimateTokens(extractTextFromUnknown(msg));
    }
  }
  if (typeof payload.prompt === 'string' && payload.prompt.length > 0) {
    tokens += estimateTokens(payload.prompt);
  }
  if (payload.input !== undefined) {
    tokens += estimateTokens(extractTextFromUnknown(payload.input));
  }
  return tokens;
}

/**
 * Computes exact integer micro-USD cost (1 USD = 1_000_000 micro-USD).
 * Rounds up to prevent fractional micro-cent undercounting.
 */
export function calculateCostMicroUsd(
  modelId: string | undefined,
  inputTokens: number,
  outputTokens: number,
  customCatalog: readonly ModelSpec[] = [],
): number {
  const spec = resolveModelSpec(modelId, customCatalog);
  const safeIn = Math.max(0, inputTokens);
  const safeOut = Math.max(0, outputTokens);
  // inputUsdPer1M == microUsd per 1 token!
  const exactMicro =
    safeIn * spec.inputUsdPer1M + safeOut * spec.outputUsdPer1M;
  return Math.ceil(exactMicro);
}

export function microUsdToUsd(microUsd: number): number {
  return Number((microUsd / MICRO_USD_PER_USD).toFixed(6));
}

export function usdToMicroUsd(usd: number): number {
  return Math.round(Math.max(0, usd) * MICRO_USD_PER_USD);
}
