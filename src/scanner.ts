import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { calculateCostMicroUsd, microUsdToUsd, resolveModelSpec } from './pricing.js';
import type { Finding, RuleId, ScanReport, Severity } from './types.js';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-test',
  'build',
  '.next',
  '.nuxt',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.burnguard',
]);

const CODE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx']);
const PY_EXTENSIONS = new Set(['.py']);
const CONFIG_FILENAMES = new Set(['nginx.conf']);

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const AI_URL_HINT =
  /(\/v1\/(?:chat\/completions|completions|responses|messages|embeddings)|api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai)/i;

const RATE_LIMIT_HINT =
  /(express-rate-limit|@fastify\/rate-limit|rateLimit\s*\(|Ratelimit\.slidingWindow|RateLimiterMemory|slowapi|Limiter\s*\()/i;

const TOKEN_BUDGET_HINT =
  /(burnguard|BurnGuardLimiter|tokensPerMinute|tokenBucket|tpm\b|estimateTokens|estimateRequestInputTokens|costCap|dailyBudget|microUsd|reserve\s*\()/i;

const AUTH_OR_GATE_HINT =
  /(authorization|x-api-key|x-tenant-id|getServerSession|getSession|verifyToken|requireAuth|authenticate|authMiddleware|clerkMiddleware|currentUser|burnguard|BurnGuardLimiter|checkQuota|consumeBudget)/i;

export interface ScanOptions {
  failOn?: Severity | 'none';
  version?: string;
}

interface SuppressionMap {
  fileRules: Set<string>;
  lineRules: Map<number, Set<string>>;
}

function collectFiles(targetPath: string): string[] {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Target path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    return [resolved];
  }

  const out: string[] = [];
  function walk(dir: string): void {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (
          CODE_EXTENSIONS.has(ext) ||
          PY_EXTENSIONS.has(ext) ||
          CONFIG_FILENAMES.has(entry.name.toLowerCase()) ||
          ext === '.conf'
        ) {
          out.push(full);
        }
      }
    }
  }
  walk(resolved);
  return out.sort();
}

function parseSuppressions(content: string): SuppressionMap {
  const fileRules = new Set<string>();
  const lineRules = new Map<number, Set<string>>();
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i];
    const nextLineMatch = lineText.match(/burnguard-ignore-next-line\s+([A-Z0-9,\s*]+)/i);
    if (nextLineMatch) {
      const targetLine = i + 2;
      const rules = nextLineMatch[1]
        .split(/[\s,]+/)
        .map((r) => r.trim().toUpperCase())
        .filter(Boolean);
      const set = lineRules.get(targetLine) ?? new Set<string>();
      for (const r of rules) set.add(r);
      lineRules.set(targetLine, set);
      continue;
    }

    const sameLineMatch = lineText.match(/burnguard-ignore\s+([A-Z0-9,\s*]+)/i);
    if (sameLineMatch) {
      const rules = sameLineMatch[1]
        .split(/[\s,]+/)
        .map((r) => r.trim().toUpperCase())
        .filter(Boolean);
      if (i === 0 && lineText.includes('burnguard-ignore-file')) {
        for (const r of rules) fileRules.add(r);
      } else {
        const targetLine = i + 1;
        const set = lineRules.get(targetLine) ?? new Set<string>();
        for (const r of rules) set.add(r);
        lineRules.set(targetLine, set);
      }
    }

    const fileLevel = lineText.match(/burnguard-ignore-file(?:\s+([A-Z0-9,\s*]+))?/i);
    if (fileLevel) {
      const raw = fileLevel[1] || '*';
      for (const r of raw.split(/[\s,]+/).map((x) => x.trim().toUpperCase()).filter(Boolean)) {
        fileRules.add(r);
      }
    }
  }

  return { fileRules, lineRules };
}

function isSuppressed(suppressions: SuppressionMap, line: number, ruleId: RuleId): boolean {
  if (suppressions.fileRules.has('*') || suppressions.fileRules.has(ruleId)) {
    return true;
  }
  const onLine = suppressions.lineRules.get(line);
  if (onLine && (onLine.has('*') || onLine.has(ruleId))) {
    return true;
  }
  return false;
}

function scriptKindFor(filePath: string): ts.ScriptKind {
  switch (path.extname(filePath).toLowerCase()) {
    case '.tsx':
      return ts.ScriptKind.TSX;
    case '.jsx':
      return ts.ScriptKind.JSX;
    case '.js':
    case '.mjs':
    case '.cjs':
      return ts.ScriptKind.JS;
    default:
      return ts.ScriptKind.TS;
  }
}

function getPropertyChain(expr: ts.Expression): string {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    return `${getPropertyChain(expr.expression)}.${expr.name.text}`;
  }
  if (ts.isCallExpression(expr)) {
    return `${getPropertyChain(expr.expression)}()`;
  }
  return '';
}

function getObjectLiteralProp(
  obj: ts.ObjectLiteralExpression,
  names: string[],
): ts.ObjectLiteralElementLike | undefined {
  for (const prop of obj.properties) {
    if (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) {
      const propName = prop.name.getText().replace(/^['"]|['"]$/g, '');
      if (names.includes(propName)) {
        return prop;
      }
    }
  }
  return undefined;
}

function hasSpreadFromClientInput(
  obj: ts.ObjectLiteralExpression,
  taintedVars: Set<string>,
): boolean {
  for (const prop of obj.properties) {
    if (ts.isSpreadAssignment(prop)) {
      const text = prop.expression.getText();
      if (
        /\b(req\.body|request\.body|body|payload|input)\b/.test(text) ||
        taintedVars.has(text)
      ) {
        return true;
      }
    }
  }
  return false;
}

function extractEnclosingScope(node: ts.Node): ts.Node {
  let curr: ts.Node | undefined = node.parent;
  while (curr) {
    if (
      ts.isFunctionDeclaration(curr) ||
      ts.isFunctionExpression(curr) ||
      ts.isArrowFunction(curr) ||
      ts.isMethodDeclaration(curr)
    ) {
      return curr;
    }
    curr = curr.parent;
  }
  return node.getSourceFile();
}

function collectClientInputAliases(scope: ts.Node): Set<string> {
  const aliases = new Set<string>();
  const scopeText = scope.getText();

  // Match `const { model, messages, max_tokens } = req.body` or `await req.json()`
  const destructureRegex =
    /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:await\s+)?(?:req\.json\(\)|request\.json\(\)|req\.body|request\.body|ctx\.req\.json\(\)|c\.req\.json\(\)|body|payload)/g;
  let match: RegExpExecArray | null;
  while ((match = destructureRegex.exec(scopeText)) !== null) {
    const vars = match[1].split(',');
    for (const v of vars) {
      const cleaned = v
        .split(':')[1]
        ?.trim()
        .split('=')[0]
        ?.trim() || v.split('=')[0].trim();
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(cleaned)) {
        aliases.add(cleaned);
      }
    }
  }

  const directRegex =
    /(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s+)?(?:req\.json\(\)|request\.json\(\)|req\.body|request\.body|c\.req\.json\(\))/g;
  while ((match = directRegex.exec(scopeText)) !== null) {
    aliases.add(match[1]);
  }
  return aliases;
}

function expressionUsesClientInput(
  exprText: string,
  taintedVars: Set<string>,
): boolean {
  if (/\b(req\.body|request\.body|c\.req|ctx\.request\.body|body\.|payload\.|input\.)/.test(exprText)) {
    return true;
  }
  for (const v of taintedVars) {
    const escaped = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (new RegExp(`\\b${escaped}\\b`).test(exprText)) {
      return true;
    }
  }
  return false;
}

function isClampedExpression(exprText: string, scopeText: string): boolean {
  if (/Math\.min\s*\(/.test(exprText)) return true;
  if (/clamp/i.test(exprText)) return true;
  if (/^\d+$/.test(exprText.trim())) return true;
  if (/^[A-Z0-9_]+$/.test(exprText.trim())) return true;
  if (/z\.number\(\).*\.max\s*\(/.test(scopeText)) return true;
  if (/\.max\s*\(/.test(scopeText) && /schema/i.test(scopeText)) return true;
  return false;
}

function detectModelLiteralFromObject(obj: ts.ObjectLiteralExpression): string | undefined {
  const modelProp = getObjectLiteralProp(obj, ['model']);
  if (!modelProp || !ts.isPropertyAssignment(modelProp)) return undefined;
  if (ts.isStringLiteral(modelProp.initializer) || ts.isNoSubstitutionTemplateLiteral(modelProp.initializer)) {
    return modelProp.initializer.text;
  }
  return undefined;
}

function findOptionsObjectForAiCall(
  call: ts.CallExpression,
): { kind: string; optionsObj?: ts.ObjectLiteralExpression; isStreamCall: boolean; urlHint?: string } | null {
  const chain = getPropertyChain(call.expression);

  if (
    chain.endsWith('.chat.completions.create') ||
    chain.endsWith('.completions.create') ||
    chain.endsWith('.responses.create')
  ) {
    const arg0 = call.arguments[0];
    return {
      kind: 'openai-sdk',
      optionsObj: arg0 && ts.isObjectLiteralExpression(arg0) ? arg0 : undefined,
      isStreamCall: false,
    };
  }

  if (chain.endsWith('.messages.create') || chain.endsWith('.messages.stream')) {
    const arg0 = call.arguments[0];
    return {
      kind: 'anthropic-sdk',
      optionsObj: arg0 && ts.isObjectLiteralExpression(arg0) ? arg0 : undefined,
      isStreamCall: chain.endsWith('.messages.stream'),
    };
  }

  if (
    chain === 'generateText' ||
    chain === 'streamText' ||
    chain === 'generateObject' ||
    chain === 'streamObject'
  ) {
    const arg0 = call.arguments[0];
    return {
      kind: 'vercel-ai-sdk',
      optionsObj: arg0 && ts.isObjectLiteralExpression(arg0) ? arg0 : undefined,
      isStreamCall: chain.startsWith('stream'),
    };
  }

  if (
    chain.endsWith('.generateContent') ||
    chain.endsWith('.generateContentStream') ||
    chain.endsWith('.models.generateContent') ||
    chain.endsWith('.models.generateContentStream')
  ) {
    const arg0 = call.arguments[0];
    return {
      kind: 'google-genai',
      optionsObj: arg0 && ts.isObjectLiteralExpression(arg0) ? arg0 : undefined,
      isStreamCall: chain.includes('Stream'),
    };
  }

  if (chain === 'fetch' || chain === 'axios.post') {
    const urlArg = call.arguments[0];
    const urlText = urlArg ? urlArg.getText() : '';
    if (AI_URL_HINT.test(urlText)) {
      let optionsObj: ts.ObjectLiteralExpression | undefined;
      if (chain === 'axios.post' && call.arguments[1] && ts.isObjectLiteralExpression(call.arguments[1])) {
        optionsObj = call.arguments[1];
      } else if (chain === 'fetch' && call.arguments[1] && ts.isObjectLiteralExpression(call.arguments[1])) {
        const fetchOpts = call.arguments[1];
        const bodyProp = getObjectLiteralProp(fetchOpts, ['body']);
        if (
          bodyProp &&
          ts.isPropertyAssignment(bodyProp) &&
          ts.isCallExpression(bodyProp.initializer) &&
          getPropertyChain(bodyProp.initializer.expression) === 'JSON.stringify' &&
          bodyProp.initializer.arguments[0] &&
          ts.isObjectLiteralExpression(bodyProp.initializer.arguments[0])
        ) {
          optionsObj = bodyProp.initializer.arguments[0];
        }
      }
      return {
        kind: 'http-ai-call',
        optionsObj,
        isStreamCall: false,
        urlHint: urlText,
      };
    }
  }

  return null;
}

function isInsideHttpRouteScope(scope: ts.Node, sourceText: string): boolean {
  const scopeText = scope.getText();
  if (
    /\bexport\s+(?:async\s+)?function\s+(?:POST|GET|PUT|PATCH)\b/.test(scopeText) ||
    /\b(req|request|res|reply|ctx|c)\b/.test(scopeText)
  ) {
    return true;
  }
  if (/\.(post|put|all|use)\s*\(/.test(sourceText) && /(app|router|fastify|hono)\b/.test(sourceText)) {
    return true;
  }
  return false;
}

function findEnclosingLoop(node: ts.Node): ts.IterationStatement | null {
  let curr: ts.Node | undefined = node.parent;
  while (curr) {
    if (
      ts.isWhileStatement(curr) ||
      ts.isDoStatement(curr) ||
      ts.isForStatement(curr)
    ) {
      return curr;
    }
    // Stop at function boundaries so an outer server loop isn't confused.
    if (
      ts.isFunctionDeclaration(curr) ||
      ts.isFunctionExpression(curr) ||
      ts.isArrowFunction(curr)
    ) {
      break;
    }
    curr = curr.parent;
  }
  return null;
}

function loopHasBound(loop: ts.IterationStatement): boolean {
  const loopText = loop.getText();
  if (ts.isForStatement(loop) && loop.condition && loop.incrementor) {
    return true;
  }
  if (
    /\b(maxSteps|maxTurns|maxIterations|maxRetries|maxLoops|budget|remaining|tokensUsed|steps\s*<|turns\s*<|attempts\s*<|i\s*<)\b/i.test(
      loopText,
    )
  ) {
    return true;
  }
  return false;
}

function estimateCallExposureUsd(modelHint?: string, requestsPerHour = 60, outputTokens = 16_384): number {
  const spec = resolveModelSpec(modelHint || 'gpt-4o');
  const perReqMicro = calculateCostMicroUsd(spec.id, 4_000, outputTokens);
  return Number((microUsdToUsd(perReqMicro) * requestsPerHour).toFixed(2));
}

function scanTypeScriptFile(
  filePath: string,
  relPath: string,
  content: string,
  suppressions: SuppressionMap,
): { findings: Finding[]; aiEndpoints: number } {
  const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true, scriptKindFor(filePath));
  const findings: Finding[] = [];
  let aiEndpoints = 0;

  const pushFinding = (f: Finding): void => {
    if (!isSuppressed(suppressions, f.line, f.ruleId)) {
      findings.push(f);
    }
  };

  const fileHasTokenBudget = TOKEN_BUDGET_HINT.test(content);
  const fileHasAuthOrGate = AUTH_OR_GATE_HINT.test(content);
  const fileHasRequestRateLimiter = RATE_LIMIT_HINT.test(content);
  let emittedBg002 = false;
  let emittedBg007 = false;

  const visit = (node: ts.Node): void => {
    // Check OpenAI/Anthropic client constructors for high maxRetries
    if (ts.isNewExpression(node)) {
      const ctorName = node.expression.getText();
      if (/^(OpenAI|Anthropic|GoogleGenerativeAI)$/.test(ctorName)) {
        const arg0 = node.arguments?.[0];
        if (arg0 && ts.isObjectLiteralExpression(arg0)) {
          const retryProp = getObjectLiteralProp(arg0, ['maxRetries']);
          if (retryProp && ts.isPropertyAssignment(retryProp)) {
            const val = Number(retryProp.initializer.getText());
            if (Number.isFinite(val) && val > 3) {
              const pos = sf.getLineAndCharacterOfPosition(retryProp.getStart(sf));
              pushFinding({
                ruleId: 'BG008',
                title: 'Excessive SDK maxRetries amplifies retry storms',
                severity: 'medium',
                category: 'retry-storm',
                file: relPath,
                line: pos.line + 1,
                column: pos.character + 1,
                snippet: retryProp.getText(),
                message: `Client configured with maxRetries=${val}, multiplying spend during 429/5xx bursts.`,
                remediation: 'Cap maxRetries <= 2 and enforce idempotency / BurnGuard loop protection before upstream calls.',
                framework: ctorName,
                estimatedHourlyExposureUsd: estimateCallExposureUsd('gpt-4o', 20, 4096),
              });
            }
          }
        }
      }
    }

    // Detect request-count-only rate limiters in files that also call AI APIs
    if (!emittedBg002 && fileHasRequestRateLimiter && !fileHasTokenBudget) {
      if (ts.isCallExpression(node)) {
        const callText = node.expression.getText();
        if (/rateLimit|slidingWindow|RateLimiter/.test(callText)) {
          const hasAiInFile =
            /(completions\.create|messages\.create|generateText|streamText|generateContent)/.test(content) ||
            AI_URL_HINT.test(content);
          if (hasAiInFile) {
            emittedBg002 = true;
            const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
            pushFinding({
              ruleId: 'BG002',
              title: 'Request-count-only rate limiter fails to cap AI token spend',
              severity: 'high',
              category: 'request-only-ratelimit',
              file: relPath,
              line: pos.line + 1,
              column: pos.character + 1,
              snippet: node.getText().split(/\r?\n/)[0].slice(0, 120),
              message:
                'Endpoint relies on request-count rate limiting without token-budget (TPM) or USD spend ceilings. Ten large-context or high-max_tokens requests bypass RPM limits and drain budgets.',
              remediation:
                'Pair or replace RPM limiting with BurnGuardLimiter (reserve worst-case input+max_tokens before dispatch, reconcile actual usage after completion).',
              framework: 'http-ratelimit',
              estimatedHourlyExposureUsd: estimateCallExposureUsd('gpt-4o', 30, 16_384),
            });
          }
        }
      }
    }

    if (ts.isCallExpression(node)) {
      const detected = findOptionsObjectForAiCall(node);
      if (detected) {
        aiEndpoints++;
        const scope = extractEnclosingScope(node);
        const scopeText = scope.getText();
        const taintedVars = collectClientInputAliases(scope);
        const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
        const line = pos.line + 1;
        const column = pos.character + 1;
        const snippet = node.getText().split(/\r?\n/)[0].slice(0, 120);
        const optionsObj = detected.optionsObj;
        const modelLiteral = optionsObj ? detectModelLiteralFromObject(optionsObj) : undefined;
        const scopeHasGuard = TOKEN_BUDGET_HINT.test(scopeText) || fileHasTokenBudget;

        // BG001: Missing or unclamped max_tokens
        if (optionsObj && !scopeHasGuard) {
          const maxTokProp = getObjectLiteralProp(optionsObj, [
            'max_tokens',
            'max_completion_tokens',
            'maxOutputTokens',
            'max_output_tokens',
            'maxTokens',
          ]);
          const spreadClient = hasSpreadFromClientInput(optionsObj, taintedVars);
          if (!maxTokProp) {
            pushFinding({
              ruleId: 'BG001',
              title: spreadClient
                ? 'Unconstrained client body spread into LLM call without max_tokens cap'
                : 'LLM invocation omits max_tokens / maxOutputTokens ceiling',
              severity: 'critical',
              category: 'unbounded-output',
              file: relPath,
              line,
              column,
              snippet,
              message: spreadClient
                ? 'Spreading raw client payload into an AI completion call lets callers set arbitrary max_tokens or model fields.'
                : 'No output token cap (max_tokens / maxOutputTokens) is set; attackers can trigger full-context generation bursts.',
              remediation:
                'Explicitly clamp output tokens (e.g. Math.min(requested, 2048)) or enforce maxOutputTokens via BurnGuardLimiter.',
              framework: detected.kind,
              estimatedHourlyExposureUsd: estimateCallExposureUsd(modelLiteral, 60, 16_384),
            });
          } else if (ts.isPropertyAssignment(maxTokProp)) {
            const valText = maxTokProp.initializer.getText();
            if (
              expressionUsesClientInput(valText, taintedVars) &&
              !isClampedExpression(valText, scopeText)
            ) {
              pushFinding({
                ruleId: 'BG001',
                title: 'Client-controlled max_tokens passed without upper bound clamp',
                severity: 'critical',
                category: 'unbounded-output',
                file: relPath,
                line,
                column,
                snippet: maxTokProp.getText(),
                message: `Client-supplied '${valText}' is forwarded directly without Math.min() or schema max validation.`,
                remediation: 'Clamp max_tokens with Math.min(Number(value) || 1024, POLICY_MAX_OUTPUT_TOKENS).',
                framework: detected.kind,
                estimatedHourlyExposureUsd: estimateCallExposureUsd(modelLiteral, 60, 32_768),
              });
            }
          }
        }

        // BG003: Client-controlled model selection without allowlist
        if (optionsObj && !scopeHasGuard) {
          const modelProp = getObjectLiteralProp(optionsObj, ['model']);
          const spreadClient = hasSpreadFromClientInput(optionsObj, taintedVars);
          const modelFromClient =
            spreadClient ||
            (modelProp &&
              ts.isPropertyAssignment(modelProp) &&
              expressionUsesClientInput(modelProp.initializer.getText(), taintedVars)) ||
            (modelProp && ts.isShorthandPropertyAssignment(modelProp) && taintedVars.has('model'));

          if (modelFromClient) {
            const hasAllowlist =
              /(ALLOWED_MODELS|allowedModels|allowlist|MODEL_ALLOWLIST|z\.enum\s*\(|includes\s*\(.*model|\.has\s*\(.*model)/i.test(
                scopeText,
              );
            if (!hasAllowlist) {
              pushFinding({
                ruleId: 'BG003',
                title: 'Client-controlled model parameter without allowlist permits tier escalation',
                severity: 'critical',
                category: 'model-escalation',
                file: relPath,
                line,
                column,
                snippet: modelProp ? modelProp.getText() : snippet,
                message:
                  'Callers can override the model (for example escalating from gpt-4o-mini to o1-pro or claude-opus-4-1), multiplying cost by up to 1000x.',
                remediation: 'Validate model against an explicit allowlist Set/array or enforce allowedModels in BurnGuard policy.',
                framework: detected.kind,
                estimatedHourlyExposureUsd: estimateCallExposureUsd('o1-pro', 10, 8_192),
              });
            }
          }
        }

        // BG004: Unbounded prompt / messages context bomb
        if (optionsObj && !scopeHasGuard) {
          const promptProp = getObjectLiteralProp(optionsObj, ['messages', 'prompt', 'contents', 'input']);
          const spreadClient = hasSpreadFromClientInput(optionsObj, taintedVars);
          const promptFromClient =
            spreadClient ||
            (promptProp &&
              ts.isPropertyAssignment(promptProp) &&
              expressionUsesClientInput(promptProp.initializer.getText(), taintedVars)) ||
            (promptProp &&
              ts.isShorthandPropertyAssignment(promptProp) &&
              taintedVars.has(promptProp.name.text));

          if (promptFromClient) {
            const hasInputBound =
              /(estimateTokens|maxInputTokens|\.slice\s*\(|messages\.length|prompt\.length|z\.string\(\)\.max|z\.array\(.*\)\.max|content-length|MAX_PROMPT)/i.test(
                scopeText,
              );
            if (!hasInputBound) {
              pushFinding({
                ruleId: 'BG004',
                title: 'Unbounded client prompt/messages forwarded without size or token ceiling',
                severity: 'high',
                category: 'context-bomb',
                file: relPath,
                line,
                column,
                snippet: promptProp ? promptProp.getText() : snippet,
                message:
                  'Attackers can send 100k+ token message arrays or giant strings in a single request, bypassing RPM limits.',
                remediation:
                  'Enforce maxMessages, character length, or estimateRequestInputTokens() <= maxInputTokens before calling upstream.',
                framework: detected.kind,
                estimatedHourlyExposureUsd: estimateCallExposureUsd(modelLiteral || 'gpt-4o', 20, 4_096),
              });
            }
          }
        }

        // BG005: Streaming without abort/timeout propagation
        const streamProp = optionsObj ? getObjectLiteralProp(optionsObj, ['stream']) : undefined;
        const isStreaming =
          detected.isStreamCall ||
          (streamProp &&
            ts.isPropertyAssignment(streamProp) &&
            streamProp.initializer.kind === ts.SyntaxKind.TrueKeyword);
        if (isStreaming && isInsideHttpRouteScope(scope, content)) {
          const hasAbort =
            /(AbortController|req\.signal|request\.signal|signal\s*:|\.on\s*\(\s*['"]close['"]|\.abort\s*\(|timeout\s*:)/i.test(
              scopeText,
            );
          if (!hasAbort) {
            pushFinding({
              ruleId: 'BG005',
              title: 'Streaming LLM route lacks client-disconnect AbortSignal propagation',
              severity: 'high',
              category: 'unpropagated-abort',
              file: relPath,
              line,
              column,
              snippet,
              message:
                'When a client disconnects mid-SSE stream, upstream token generation continues uncancelled and burns API budget.',
              remediation:
                'Wire an AbortController to req.on("close") / req.signal and pass { signal } into the AI SDK or fetch call.',
              framework: detected.kind,
              estimatedHourlyExposureUsd: estimateCallExposureUsd(modelLiteral, 30, 8_192),
            });
          }
        }

        // BG006: Unbounded loop around AI call
        const enclosingLoop = findEnclosingLoop(node);
        if (enclosingLoop && !loopHasBound(enclosingLoop)) {
          pushFinding({
            ruleId: 'BG006',
            title: 'AI call inside unbounded loop risks runaway agent spend',
            severity: 'high',
            category: 'unbounded-loop',
            file: relPath,
            line,
            column,
            snippet,
            message:
              'An LLM invocation executes inside a loop lacking an explicit iteration cap or cumulative token/USD budget check.',
            remediation:
              'Add an explicit maxSteps/maxTurns limit and check cumulative BurnGuard budget before each loop iteration.',
            framework: detected.kind,
            estimatedHourlyExposureUsd: estimateCallExposureUsd(modelLiteral, 120, 4_096),
          });
        }

        // BG007: Unauthenticated & unbudgeted public route
        if (!emittedBg007 && isInsideHttpRouteScope(scope, content) && !fileHasAuthOrGate) {
          emittedBg007 = true;
          pushFinding({
            ruleId: 'BG007',
            title: 'AI HTTP route has neither authentication nor per-tenant spend gate',
            severity: 'medium',
            category: 'missing-budget-gate',
            file: relPath,
            line,
            column,
            snippet,
            message:
              'No auth/session/API-key check or per-tenant spend/quota gate detected in this AI route handler.',
            remediation:
              'Require authenticated tenant identity and enforce per-tenant + global daily USD caps via BurnGuard.',
            framework: detected.kind,
            estimatedHourlyExposureUsd: estimateCallExposureUsd(modelLiteral, 60, 4_096),
          });
        }
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sf);
  return { findings, aiEndpoints };
}

function scanPythonFile(
  relPath: string,
  content: string,
  suppressions: SuppressionMap,
): { findings: Finding[]; aiEndpoints: number } {
  const lines = content.split(/\r?\n/);
  const findings: Finding[] = [];
  let aiEndpoints = 0;

  const pushFinding = (f: Finding): void => {
    if (!isSuppressed(suppressions, f.line, f.ruleId)) {
      findings.push(f);
    }
  };

  const hasTokenBudget = TOKEN_BUDGET_HINT.test(content);
  const hasRpmOnly = /(@limiter\.limit|Limiter\(|slowapi)/i.test(content);

  if (hasRpmOnly && !hasTokenBudget && /(chat\.completions\.create|messages\.create|litellm\.completion)/.test(content)) {
    const idx = lines.findIndex((l) => /limiter\.limit|Limiter\(/i.test(l));
    pushFinding({
      ruleId: 'BG002',
      title: 'Request-count-only FastAPI/Flask limiter leaves token budget unprotected',
      severity: 'high',
      category: 'request-only-ratelimit',
      file: relPath,
      line: Math.max(1, idx + 1),
      column: 1,
      snippet: lines[Math.max(0, idx)].trim().slice(0, 120),
      message: 'RPM-only rate limiting does not bound prompt length or max_tokens cost amplification.',
      remediation: 'Add token-aware budget reservation or route through BurnGuard proxy.',
      framework: 'python-web',
      estimatedHourlyExposureUsd: estimateCallExposureUsd('gpt-4o', 30, 16_384),
    });
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/(chat\.completions\.create|messages\.create|litellm\.completion)\s*\(/.test(line)) {
      aiEndpoints++;
      const block = lines.slice(i, Math.min(lines.length, i + 12)).join('\n');
      const contextBefore = lines.slice(Math.max(0, i - 15), i + 1).join('\n');

      if (!hasTokenBudget && !/\bmax_tokens\s*=/.test(block) && !/\bmax_completion_tokens\s*=/.test(block)) {
        pushFinding({
          ruleId: 'BG001',
          title: 'Python LLM call omits max_tokens cap',
          severity: 'critical',
          category: 'unbounded-output',
          file: relPath,
          line: i + 1,
          column: 1,
          snippet: line.trim().slice(0, 120),
          message: 'No max_tokens argument passed to completion call.',
          remediation: 'Pass an explicit bounded max_tokens=min(req_max, 2048).',
          framework: 'python-ai',
          estimatedHourlyExposureUsd: estimateCallExposureUsd('gpt-4o', 60, 16_384),
        });
      } else if (/\bmax_tokens\s*=\s*(?:payload|body|req|data|request)\b/.test(block) && !/min\s*\(/.test(block)) {
        pushFinding({
          ruleId: 'BG001',
          title: 'Python LLM call forwards unclamped client max_tokens',
          severity: 'critical',
          category: 'unbounded-output',
          file: relPath,
          line: i + 1,
          column: 1,
          snippet: line.trim().slice(0, 120),
          message: 'Client-controlled max_tokens lacks min(..., MAX_OUTPUT_TOKENS) clamping.',
          remediation: 'Clamp max_tokens with min(int(payload.max_tokens), 2048).',
          framework: 'python-ai',
          estimatedHourlyExposureUsd: estimateCallExposureUsd('gpt-4o', 60, 32_768),
        });
      }

      if (
        /\bmodel\s*=\s*(?:payload|body|req|data|request)\b/.test(block) &&
        !/(ALLOWED_MODELS|allowlist|Literal\[)/.test(contextBefore + '\n' + block)
      ) {
        pushFinding({
          ruleId: 'BG003',
          title: 'Python LLM call allows arbitrary client model selection',
          severity: 'critical',
          category: 'model-escalation',
          file: relPath,
          line: i + 1,
          column: 1,
          snippet: line.trim().slice(0, 120),
          message: 'Client can escalate model parameter without allowlist check.',
          remediation: 'Validate model against ALLOWED_MODELS before invoking client.',
          framework: 'python-ai',
          estimatedHourlyExposureUsd: estimateCallExposureUsd('o1-pro', 10, 8_192),
        });
      }

      if (/while\s+True\s*:/.test(contextBefore) && !/(max_steps|max_turns|budget|break)/i.test(contextBefore)) {
        pushFinding({
          ruleId: 'BG006',
          title: 'Python LLM call inside unbounded while True loop',
          severity: 'high',
          category: 'unbounded-loop',
          file: relPath,
          line: i + 1,
          column: 1,
          snippet: line.trim().slice(0, 120),
          message: 'Unbounded while True loop around AI completion risks infinite token burn.',
          remediation: 'Bound loop iterations with range(MAX_STEPS) and cumulative cost ceiling.',
          framework: 'python-ai',
          estimatedHourlyExposureUsd: estimateCallExposureUsd('gpt-4o', 120, 4_096),
        });
      }
    }
  }

  return { findings, aiEndpoints };
}

function scanNginxConfig(
  relPath: string,
  content: string,
  suppressions: SuppressionMap,
): { findings: Finding[]; aiEndpoints: number } {
  const lines = content.split(/\r?\n/);
  const findings: Finding[] = [];
  let aiEndpoints = 0;

  const hasAiLocation = /location\s+[^\{]*(\/v1\/|\/api\/(?:chat|ai|generate|completions))/i.test(content);
  if (!hasAiLocation) {
    return { findings, aiEndpoints };
  }
  aiEndpoints = 1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/\blimit_req_zone\b|\blimit_req\b/.test(line) && !TOKEN_BUDGET_HINT.test(content)) {
      const f: Finding = {
        ruleId: 'BG002',
        title: 'Nginx limit_req throttles requests only, not LLM token/cost consumption',
        severity: 'high',
        category: 'request-only-ratelimit',
        file: relPath,
        line: i + 1,
        column: 1,
        snippet: line.trim().slice(0, 120),
        message:
          'Nginx limit_req counts HTTP requests/sec without inspecting JSON body max_tokens, model tier, or prompt length.',
        remediation:
          'Proxy AI routes through BurnGuard (`burnguard proxy`) or an auth_request token-budget gateway.',
        framework: 'nginx',
        estimatedHourlyExposureUsd: estimateCallExposureUsd('gpt-4o', 30, 16_384),
      };
      if (!isSuppressed(suppressions, f.line, f.ruleId)) findings.push(f);
      break;
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/\bproxy_next_upstream\b/.test(line) && /(timeout|http_502|http_503|http_504|error)/.test(line)) {
      const f: Finding = {
        ruleId: 'BG008',
        title: 'Nginx proxy_next_upstream may silently duplicate expensive AI POST completions',
        severity: 'medium',
        category: 'retry-storm',
        file: relPath,
        line: i + 1,
        column: 1,
        snippet: line.trim().slice(0, 120),
        message: 'Retrying timed-out AI POST requests across upstreams doubles LLM token billing on slow prompts.',
        remediation: 'Disable proxy_next_upstream for non-idempotent POST AI completion locations.',
        framework: 'nginx',
        estimatedHourlyExposureUsd: estimateCallExposureUsd('gpt-4o', 20, 4_096),
      };
      if (!isSuppressed(suppressions, f.line, f.ruleId)) findings.push(f);
    }
  }

  return { findings, aiEndpoints };
}

/**
 * Scans a file or repository directory for AI endpoint cost-drain vulnerabilities.
 */
export function scanTarget(targetPath: string, options: ScanOptions = {}): ScanReport {
  const resolvedTarget = path.resolve(targetPath);
  const baseDir = fs.statSync(resolvedTarget).isFile()
    ? path.dirname(resolvedTarget)
    : resolvedTarget;
  const files = collectFiles(resolvedTarget);

  const findings: Finding[] = [];
  let aiEndpointsDetected = 0;

  for (const filePath of files) {
    const relPath = path.relative(baseDir, filePath).replace(/\\/g, '/');
    const content = fs.readFileSync(filePath, 'utf8');
    const suppressions = parseSuppressions(content);
    const ext = path.extname(filePath).toLowerCase();

    if (CODE_EXTENSIONS.has(ext)) {
      const res = scanTypeScriptFile(filePath, relPath, content, suppressions);
      findings.push(...res.findings);
      aiEndpointsDetected += res.aiEndpoints;
    } else if (PY_EXTENSIONS.has(ext)) {
      const res = scanPythonFile(relPath, content, suppressions);
      findings.push(...res.findings);
      aiEndpointsDetected += res.aiEndpoints;
    } else if (CONFIG_FILENAMES.has(path.basename(filePath).toLowerCase()) || ext === '.conf') {
      const res = scanNginxConfig(relPath, content, suppressions);
      findings.push(...res.findings);
      aiEndpointsDetected += res.aiEndpoints;
    }
  }

  findings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );

  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  let totalExposure = 0;
  for (const f of findings) {
    bySeverity[f.severity]++;
    totalExposure += f.estimatedHourlyExposureUsd;
  }

  const failOn = options.failOn ?? 'high';
  const passed =
    failOn === 'none'
      ? true
      : !findings.some((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[failOn]);

  return {
    tool: 'burnguard',
    version: options.version ?? '0.1.0',
    targetDir: resolvedTarget,
    generatedAt: new Date().toISOString(),
    summary: {
      filesScanned: files.length,
      aiEndpointsDetected,
      totalFindings: findings.length,
      bySeverity,
      estimatedHourlyExposureUsd: Number(totalExposure.toFixed(2)),
      passed,
      failOn,
    },
    findings,
  };
}
