export type Severity = 'critical' | 'high' | 'medium' | 'low';

export const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export interface Finding {
  ruleId: string;
  severity: Severity;
  /** Path relative to the scan root, POSIX separators. */
  file: string;
  /** 1-based line number (0 = whole file / project-level). */
  line: number;
  message: string;
  fix: string;
}

export interface SourceFile {
  /** Path relative to the scan root, POSIX separators. */
  path: string;
  absPath: string;
  content: string;
  lines: string[];
}

export interface ScanContext {
  root: string;
  files: SourceFile[];
  /** Files tracked by git (relative paths), or null when the root is not inside a git work tree. */
  gitTracked: Set<string> | null;
  /** Files that were too large to scan. */
  tooLarge: string[];
  /** Files that could not be read or parsed. Rules add to it. */
  unread: string[];
}

export interface Rule {
  id: string;
  severity: Severity;
  description: string;
  run(ctx: ScanContext): Finding[];
}

export interface AuditReport {
  root: string;
  filesScanned: number;
  findings: Finding[];
  suppressed: number;
  tooLarge: string[];
  /** Files that could not be read or parsed, so some rules did not see them. */
  unread: string[];
  /** Ids of rules that stopped with an error, so what they look for was not checked. */
  failedRules: string[];
  durationMs: number;
}

/** Converts a string offset to a 1-based line number. */
export function lineAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}
