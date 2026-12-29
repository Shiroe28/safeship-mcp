import type { AuditReport, Finding, Severity } from './types.js';

const TAG: Record<Severity, string> = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW' };
const DEFAULT_FINDINGS = 25;
/** ~4 chars per token; keep the whole report under ~800 tokens, unless the caller asks for a number of findings. */
const CHAR_BUDGET = 3000;

function line(f: Finding): string {
  const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;
  return `- [${TAG[f.severity]}] ${loc} ${f.ruleId}: ${f.message} Fix: ${f.fix}`;
}

const few = (files: string[]) => files.slice(0, 3).join(', ') + (files.length > 3 ? ` and ${files.length - 3} more` : '');

/** Compact, LLM-oriented report. Highest severity first. Without `maxFindings` it also stays within a character budget. */
export function formatReport(r: AuditReport, maxFindings?: number): string {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 } as Record<Severity, number>;
  for (const f of r.findings) counts[f.severity]++;
  // An audit that is not complete never passes.
  const incomplete = r.failedRules.length > 0 || r.unread.length > 0;
  const verdict = counts.critical + counts.high > 0 ? 'BLOCK DEPLOY' : r.findings.length > 0 || incomplete ? 'REVIEW' : 'PASS';
  const header = [
    `safeship audit: ${verdict}`,
    `${r.filesScanned} files, ${r.durationMs}ms | critical ${counts.critical}, high ${counts.high}, medium ${counts.medium}, low ${counts.low}` +
      (r.suppressed ? ` | ${r.suppressed} suppressed` : ''),
    ...(r.tooLarge.length ? [`Not scanned, over 1 MB: ${few(r.tooLarge)}`] : []),
    ...(r.unread.length ? [`Not fully checked, could not be read or parsed: ${few(r.unread)}`] : []),
    ...(r.failedRules.length ? [`Not checked, because the rule crashed: ${r.failedRules.join(', ')}`] : []),
  ].join('\n');
  if (r.findings.length === 0) return `${header}\nNo issues found.`;

  const out: string[] = [];
  let used = header.length;
  let shown = 0;
  for (const f of r.findings) {
    if (shown >= (maxFindings ?? DEFAULT_FINDINGS)) break;
    const l = line(f);
    if (maxFindings === undefined && used + l.length + 1 > CHAR_BUDGET) break;
    out.push(l);
    used += l.length + 1;
    shown++;
  }
  const rest = r.findings.length - shown;
  if (rest > 0) out.push(`- ...${rest} more (fix the above, then re-run, or raise maxFindings or minSeverity).`);
  out.push('Suppress a reviewed false positive with `// safeship-ignore <rule-id>` (or `#` in Python/SQL `--`).');
  return `${header}\n${out.join('\n')}`;
}
