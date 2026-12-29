#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { z } from 'zod';
import { runAudit } from './audit.js';
import { formatReport } from './formatter.js';
import { ALL_RULES } from './rules/index.js';

const VERSION: string = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const severity = z.enum(['critical', 'high', 'medium', 'low']);

function createServer(): McpServer {
  const server = new McpServer({ name: 'safeship-mcp', version: VERSION }, { capabilities: { tools: {}, prompts: {} } });

  server.registerTool(
    'audit_project',
    {
      title: 'Pre-deploy security audit',
      description:
        'Statically audits a local project (Next.js, Supabase SQL, Python/FastAPI, .env files) for leaked secrets, missing auth, missing RLS and unsafe config. Read-only; nothing leaves the machine.',
      inputSchema: z.object({
        path: z.string().optional().describe('Absolute path to the project root. Defaults to the server working directory.'),
        minSeverity: severity.optional().describe('Lowest severity to report. Default: low.'),
        maxFindings: z.number().int().min(1).max(100).optional().describe('Maximum findings listed. Without it, up to 25 that fit in about 800 tokens.'),
      }),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ path, minSeverity, maxFindings }) => {
      try {
        const report = await runAudit(path ?? process.cwd(), { minSeverity });
        return { content: [{ type: 'text', text: formatReport(report, maxFindings) }] };
      } catch (err) {
        return { isError: true, content: [{ type: 'text', text: `safeship audit failed: ${err instanceof Error ? err.message : String(err)}` }] };
      }
    },
  );

  server.registerTool(
    'list_rules',
    {
      title: 'List safeship rules',
      description: 'Lists every rule id, its severity and what it detects.',
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async () => ({
      content: [{ type: 'text', text: ALL_RULES.map(r => `${r.id} [${r.severity}]: ${r.description}`).join('\n') || 'No rules registered.' }],
    }),
  );

  server.registerPrompt(
    'pre_deploy_check',
    {
      title: 'Pre-deploy security check',
      description: 'Run a safeship audit on a project and fix every blocking finding.',
      argsSchema: z.object({ path: z.string().optional().describe('Project root to audit.') }),
    },
    ({ path }) => ({
      messages: [{
        role: 'user' as const,
        content: {
          type: 'text' as const,
          text: `Call the safeship audit_project tool${path ? ` with path "${path}"` : ''}. For every CRIT and HIGH finding, open the file, apply the suggested fix, and explain the change in one line. Re-run the audit until the verdict is not BLOCK DEPLOY. Only suppress a finding with a safeship-ignore comment if you can state why it is a false positive.`,
        },
      }],
    }),
  );

  return server;
}

serveStdio(createServer);
console.error(`[safeship-mcp] v${VERSION} ready on stdio`);
