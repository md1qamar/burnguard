import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { formatScanMarkdown, formatScanPretty, formatScanSarif, scanTarget } from '../src/index.js';

function withTempWorkspace(files: Record<string, string>, fn: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'burnguard-scan-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('AST scanner detects all key AI endpoint cost-drain vulnerabilities in Express and Next.js routes', () => {
  withTempWorkspace(
    {
      'src/routes/chat.ts': `
import rateLimit from 'express-rate-limit';
import OpenAI from 'openai';

const openai = new OpenAI({ maxRetries: 8 });
const limiter = rateLimit({ windowMs: 60_000, max: 30 });

export function registerChat(app: any) {
  app.post('/api/chat', limiter, async (req: any, res: any) => {
    const completion = await openai.chat.completions.create({
      model: req.body.model,
      messages: req.body.messages,
      max_tokens: req.body.max_tokens,
      stream: true,
    });
    res.json(completion);
  });
}
`,
      'app/api/agent/route.ts': `
import { generateText } from 'ai';

export async function POST(request: Request) {
  const body = await request.json();
  while (true) {
    const out = await generateText({
      ...body,
    });
    if (out.text.includes('DONE')) return Response.json(out);
  }
}
`,
    },
    (dir) => {
      const report = scanTarget(dir, { failOn: 'high' });
      const ruleIds = new Set(report.findings.map((f) => f.ruleId));

      assert.equal(report.summary.passed, false);
      assert.equal(report.summary.filesScanned, 2);
      assert.equal(report.summary.aiEndpointsDetected, 2);
      for (const expected of ['BG001', 'BG002', 'BG003', 'BG004', 'BG005', 'BG006', 'BG007', 'BG008']) {
        assert.ok(ruleIds.has(expected as never), `Expected rule ${expected} to be reported`);
      }

      const sarif = JSON.parse(formatScanSarif(report)) as { version: string; runs: Array<{ results: unknown[] }> };
      assert.equal(sarif.version, '2.1.0');
      assert.ok(sarif.runs[0].results.length >= 8);

      const md = formatScanMarkdown(report);
      assert.ok(md.includes('BurnGuard AI Endpoint Cost-Drain Audit'));

      const pretty = formatScanPretty(report);
      assert.ok(pretty.includes('RESULT: FAILED'));
    },
  );
});

test('AST scanner produces zero false positives on properly defended AI routes', () => {
  withTempWorkspace(
    {
      'src/routes/safe-chat.ts': `
import OpenAI from 'openai';
import { BurnGuardLimiter, estimateRequestInputTokens } from 'burnguard';

const openai = new OpenAI({ maxRetries: 2 });
const ALLOWED_MODELS = new Set(['gpt-4o-mini', 'gpt-4.1-mini']);
const guard = new BurnGuardLimiter();

export async function POST(req: any, res: any) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).end();

  const { model, messages, max_tokens } = req.body;
  if (!ALLOWED_MODELS.has(model)) return res.status(403).end();
  if (!Array.isArray(messages) || messages.length > 20) return res.status(400).end();
  if (estimateRequestInputTokens({ messages }) > 8000) return res.status(413).end();

  const reservation = guard.reserve({ tenantId: 'user-1', model, messages, maxTokens: max_tokens });
  if (!reservation.allowed) return res.status(reservation.httpStatus).end();

  const controller = new AbortController();
  req.on('close', () => controller.abort());

  const stream = await openai.chat.completions.create(
    {
      model,
      messages: messages.slice(0, 20),
      max_tokens: Math.min(Number(max_tokens || 512), 2048),
      stream: true,
    },
    { signal: controller.signal },
  );
  return stream;
}
`,
    },
    (dir) => {
      const report = scanTarget(dir, { failOn: 'low' });
      assert.equal(report.summary.aiEndpointsDetected, 1);
      assert.equal(report.findings.length, 0);
      assert.equal(report.summary.passed, true);
    },
  );
});

test('scanner handles Python FastAPI, Nginx configs, and inline suppressions', () => {
  withTempWorkspace(
    {
      'api/server.py': `
from slowapi import Limiter
limiter = Limiter(key_func=lambda: "ip")

@app.post("/chat")
@limiter.limit("30/minute")
def chat(payload):
    while True:
        res = client.chat.completions.create(
            model=payload.model,
            messages=payload.messages
        )
        return res
`,
      'deploy/nginx.conf': `
limit_req_zone $binary_remote_addr zone=ai:10m rate=10r/s;
server {
  location /v1/chat/completions {
    limit_req zone=ai burst=20;
    proxy_next_upstream error timeout http_502;
    proxy_pass http://ai_backend;
  }
}
`,
      'src/suppressed.ts': `
// burnguard-ignore-file BG007
export async function POST(req: any) {
  // burnguard-ignore-next-line BG001
  return await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    body: JSON.stringify({ model: 'gpt-4o-mini', messages: [] }),
  });
}
`,
    },
    (dir) => {
      const report = scanTarget(dir, { failOn: 'high' });
      const pyFindings = report.findings.filter((f) => f.file === 'api/server.py').map((f) => f.ruleId);
      assert.ok(pyFindings.includes('BG001'));
      assert.ok(pyFindings.includes('BG002'));
      assert.ok(pyFindings.includes('BG003'));
      assert.ok(pyFindings.includes('BG006'));

      const nginxFindings = report.findings.filter((f) => f.file === 'deploy/nginx.conf').map((f) => f.ruleId);
      assert.deepEqual(nginxFindings.sort(), ['BG002', 'BG008']);

      const suppressedFindings = report.findings.filter((f) => f.file === 'src/suppressed.ts');
      assert.equal(suppressedFindings.length, 0);
    },
  );
});
