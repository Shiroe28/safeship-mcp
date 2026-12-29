import { buildContext, isSuppressed } from './scanner.js';
import { ALL_RULES } from './rules/index.js';
import { SEVERITY_ORDER, type AuditReport, type Finding, type Rule, type Severity } from './types.js';

export interface AuditOptions {
  minSeverity?: Severity;
  rules?: Rule[];
}

export async function runAudit(root: string, opts: AuditOptions = {}): Promise<AuditReport> {
  const started = Date.now();
  const { ctx, ignore } = await buildContext(root);
  const byPath = new Map(ctx.files.map(f => [f.path, f]));
  const min = SEVERITY_ORDER[opts.minSeverity ?? 'low'];
  const findings: Finding[] = [];
  const failedRules: string[] = [];
  let suppressed = 0;

  for (const rule of opts.rules ?? ALL_RULES) {
    if (ignore.rules.has(rule.id)) continue;
    let results: Finding[];
    try {
      results = rule.run(ctx);
    } catch (err) {
      console.error(`[safeship] rule ${rule.id} crashed:`, err);
      failedRules.push(rule.id);
      continue;
    }
    for (const f of results) {
      if (isSuppressed(byPath.get(f.file), f.line, f.ruleId)) { suppressed++; continue; }
      if (SEVERITY_ORDER[f.severity] <= min) findings.push(f);
    }
  }

  const seen = new Set<string>();
  const unique = findings.filter(f => {
    const key = `${f.ruleId}|${f.file}|${f.line}`;
    return seen.has(key) ? false : (seen.add(key), true);
  });
  unique.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.file.localeCompare(b.file) || a.line - b.line);
  return { root: ctx.root, filesScanned: ctx.files.length, findings: unique, suppressed, tooLarge: ctx.tooLarge, unread: ctx.unread, failedRules, durationMs: Date.now() - started };
}
