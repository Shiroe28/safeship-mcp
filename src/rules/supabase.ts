import { lineAt, type Finding, type Rule } from '../types.js';
import { isCode, stripComments } from './util.js';

const IDENT = String.raw`(?:"[^"]+"|[\w$]+)`;
const TABLE_NAME = String.raw`(?:(${IDENT})\s*\.\s*)?(${IDENT})`;
const CREATE_TABLE = new RegExp(String.raw`\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?${TABLE_NAME}`, 'gi');
const ENABLE_RLS = new RegExp(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${TABLE_NAME}\s+enable\s+row\s+level\s+security`, 'gi');
const DROP_TABLE = new RegExp(String.raw`\bdrop\s+table\s+(?:if\s+exists\s+)?(${TABLE_NAME}(?:\s*,\s*${TABLE_NAME})*)`, 'gi');
const DISABLE_RLS = new RegExp(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${TABLE_NAME}\s+disable\s+row\s+level\s+security`, 'gi');
// [^;] keeps a match inside one statement.
const PERMISSIVE_POLICY = /\bcreate\s+policy\s+("[^"]+"|\w+)\s+on\s+([\w."]+)[^;]*?(?:using|with\s+check)\s*\(\s*true\s*\)[^;]*/gi;

const norm = (s: string | undefined) => (s ?? '').replace(/"/g, '').toLowerCase();
/** Postgres puts a table without a schema in public. */
const tableKey = (m: RegExpMatchArray) => `${norm(m[1]) || 'public'}.${norm(m[2])}`;
const isExposedSchema = (schema: string) => schema === '' || schema === 'public';

interface Statement { table: string; path: string; index: number }

/** Whether `a` surely runs after `b` on the same table, view or function: later in one file, or in a later numbered migration next to it. */
function runsAfter(a: Statement, b: Statement): boolean {
  if (a.table !== b.table) return false;
  if (a.path === b.path) return a.index > b.index;
  const split = (path: string) => [path.slice(0, path.lastIndexOf('/') + 1), path.slice(path.lastIndexOf('/') + 1)] as const;
  const [dirA, nameA] = split(a.path), [dirB, nameB] = split(b.path);
  // Files that undo a migration do not run on the way up.
  if (dirA !== dirB || [nameA, nameB].some(n => !/^\d/.test(n) || /[._-](down|undo|revert|rollback)\b/i.test(n))) return false;
  const [numberA, numberB] = [nameA, nameB].map(n => BigInt(/^\d+/.exec(n)![0]));
  return numberA! > numberB!;
}

const rlsMissing: Rule = {
  id: 'supabase/rls-missing',
  severity: 'critical',
  description: 'Tables created in the public schema without ENABLE ROW LEVEL SECURITY in any migration.',
  run(ctx) {
    const sql = ctx.files.filter(f => f.path.endsWith('.sql')).map(f => ({ f, text: stripComments(f.content, 'sql') }));
    const enables: Statement[] = [];
    for (const { f, text } of sql) {
      for (const m of text.matchAll(ENABLE_RLS)) {
        enables.push({ table: tableKey(m), path: f.path, index: m.index });
      }
    }
    const drops = sql.flatMap(({ f, text }) => [...text.matchAll(DROP_TABLE)].flatMap(d =>
      [...d[1]!.matchAll(new RegExp(TABLE_NAME, 'g'))].map(m => ({ table: tableKey(m), path: f.path, index: d.index }))));
    const out: Finding[] = [];
    for (const { f, text } of sql) {
      for (const m of text.matchAll(CREATE_TABLE)) {
        const schema = norm(m[1]), table = norm(m[2]);
        if (!isExposedSchema(schema)) continue;
        const here = { table: tableKey(m), path: f.path, index: m.index };
        if (drops.some(d => runsAfter(d, here))) continue;
        // RLS goes away with a table, so a new table with the same name needs it again.
        const lost = (e: Statement) => drops.some(d => runsAfter(d, e) && runsAfter(here, d));
        if (enables.some(e => e.table === here.table && !lost(e))) continue;
        out.push({
          ruleId: 'supabase/rls-missing', severity: 'critical', file: f.path, line: lineAt(text, m.index),
          message: `Table "${table}" has no ENABLE ROW LEVEL SECURITY; the anon key can read and write every row via the REST API.`,
          fix: `Add "alter table public.${table} enable row level security;" plus explicit policies.`,
        });
      }
      for (const m of text.matchAll(DISABLE_RLS)) {
        if (!isExposedSchema(norm(m[1]))) continue;
        const here = { table: tableKey(m), path: f.path, index: m.index };
        if (enables.some(e => runsAfter(e, here))) continue;
        out.push({
          ruleId: 'supabase/rls-missing', severity: 'critical', file: f.path, line: lineAt(text, m.index),
          message: `RLS is explicitly disabled on "${norm(m[2])}".`,
          fix: 'Keep RLS enabled and grant access through policies instead.',
        });
      }
    }
    return out;
  },
};

const permissivePolicy: Rule = {
  id: 'supabase/permissive-policy',
  severity: 'high',
  description: 'RLS policies that allow writes with USING (true) / WITH CHECK (true).',
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!f.path.endsWith('.sql')) continue;
      const text = stripComments(f.content, 'sql');
      for (const m of text.matchAll(PERMISSIVE_POLICY)) {
        if (/\bfor\s+select\b/i.test(m[0]) || !/\bfor\s+(all|insert|update|delete)\b|\bwith\s+check\b/i.test(m[0])) continue;
        out.push({
          ruleId: 'supabase/permissive-policy', severity: 'high', file: f.path, line: lineAt(text, m.index),
          message: `Policy ${m[1]} on ${m[2]} lets any role write any row (true).`,
          fix: 'Scope the policy, e.g. using (auth.uid() = user_id) with check (auth.uid() = user_id), and restrict "to authenticated".',
        });
      }
    }
    return out;
  },
};

const CREATE_FUNCTION = new RegExp(String.raw`\bcreate\s+(?:or\s+replace\s+)?function\s+${TABLE_NAME}[^;]*`, 'gi');
const DROP_FUNCTION = new RegExp(String.raw`\bdrop\s+function\s+(?:if\s+exists\s+)?${TABLE_NAME}`, 'gi');
const ALTER_FUNCTION = new RegExp(String.raw`\balter\s+function\s+${TABLE_NAME}[^;]*?\bset\s+search_path\b`, 'gi');

/** Blanks out $$ bodies $$, so a semicolon inside one does not end the statement. */
const withoutBodies = (sql: string) => sql.replace(/(\$\w*\$)[\s\S]*?\1/g, s => s.replace(/[^\n]/g, ' '));

const definerSearchPath: Rule = {
  id: 'supabase/definer-search-path',
  severity: 'medium',
  description: 'SECURITY DEFINER functions without a fixed search_path.',
  run(ctx) {
    const sql = ctx.files.filter(f => f.path.endsWith('.sql')).map(f => ({ f, text: withoutBodies(stripComments(f.content, 'sql')) }));
    const all = sql.flatMap(({ f, text }) => [
      ...[...text.matchAll(CREATE_FUNCTION)].map(m => ({ m, safe: !/\bsecurity\s+definer\b/i.test(m[0]) || /\bset\s+search_path\b/i.test(m[0]) })),
      ...[...text.matchAll(DROP_FUNCTION), ...text.matchAll(ALTER_FUNCTION)].map(m => ({ m, safe: true })),
    ].map(({ m, safe }) => ({ f, text, m, safe, table: tableKey(m), path: f.path, index: m.index })));
    return all
      .filter(here => !here.safe && !all.some(later => later.safe && runsAfter(later, here)))
      .map(({ f, text, m }): Finding => ({
        ruleId: 'supabase/definer-search-path', severity: 'medium', file: f.path, line: lineAt(text, m.index),
        message: `Function "${norm(m[2])}" runs with the rights of its owner, and the caller can choose which tables its names mean.`,
        fix: "Add set search_path = '' to the function, and write full names such as public.users inside it.",
      }));
  },
};

const CREATE_VIEW = new RegExp(String.raw`\bcreate\s+(?:or\s+replace\s+)?(?:recursive\s+)?view\s+${TABLE_NAME}[^;]*?\bas\b`, 'gi');
const DROP_VIEW = new RegExp(String.raw`\bdrop\s+view\s+(?:if\s+exists\s+)?${TABLE_NAME}`, 'gi');
const ALTER_VIEW = new RegExp(String.raw`\balter\s+view\s+(?:if\s+exists\s+)?${TABLE_NAME}\s+set\s*\([^)]*`, 'gi');
const INVOKER = /\bsecurity_invoker\s*(?:=\s*'?(?:true|on|1)\b|[,)]|$)/i;

const viewRights: Rule = {
  id: 'supabase/view-bypasses-rls',
  severity: 'medium',
  description: 'Views in the public schema without security_invoker, which skip row level security.',
  run(ctx) {
    const sql = ctx.files.filter(f => f.path.endsWith('.sql')).map(f => ({ f, text: withoutBodies(stripComments(f.content, 'sql')) }));
    const all = sql.flatMap(({ f, text }) => [
      ...[...text.matchAll(CREATE_VIEW)].map(m => ({ m, safe: INVOKER.test(m[0]) })),
      ...[...text.matchAll(DROP_VIEW)].map(m => ({ m, safe: true })),
      ...[...text.matchAll(ALTER_VIEW)].filter(m => INVOKER.test(m[0])).map(m => ({ m, safe: true })),
    ].map(({ m, safe }) => ({ f, text, m, safe, table: tableKey(m), path: f.path, index: m.index })));
    return all
      .filter(here => !here.safe && isExposedSchema(norm(here.m[1])) && !all.some(later => later.safe && runsAfter(later, here)))
      .map(({ f, text, m }): Finding => ({
        ruleId: 'supabase/view-bypasses-rls', severity: 'medium', file: f.path, line: lineAt(text, m.index),
        message: `View "${norm(m[2])}" reads with the rights of its owner, so row level security of its tables does not apply.`,
        fix: `Create it with (security_invoker = true), or run "alter view public.${norm(m[2])} set (security_invoker = true);".`,
      }));
  },
};

const CLIENT_PATH = /(^|\/)(components|hooks|public|client|frontend|web\/src|src\/app\/.*\/page\.[jt]sx?$|app\/.*\/page\.[jt]sx?$|pages\/(?!api\/))/;

const serviceRoleClient: Rule = {
  id: 'supabase/service-role-client',
  severity: 'critical',
  description: 'Supabase service_role key used in client-side code (components, hooks, pages, "use client" files).',
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isCode(f.path)) continue;
      const text = stripComments(f.content, 'js');
      const useClient = /^\s*(['"])use client\1/.test(text);
      if (!useClient && !CLIENT_PATH.test(f.path)) continue;
      for (const m of text.matchAll(/\b(?:SUPABASE_SERVICE_ROLE(?:_KEY)?|SERVICE_ROLE_KEY|service_role)\b/g)) {
        // process.env access inside "use client" files is reported by nextjs/client-secret-env.
        if (useClient && /process\.env\.$/.test(text.slice(Math.max(0, m.index - 12), m.index))) continue;
        out.push({
          ruleId: 'supabase/service-role-client', severity: 'critical', file: f.path, line: lineAt(text, m.index),
          message: 'service_role bypasses RLS and must never reach the browser.',
          fix: 'Use the anon key with RLS in client code; move service_role usage to a server-only module (import "server-only").',
        });
        break;
      }
    }
    return out;
  },
};

export const supabaseRules: Rule[] = [rlsMissing, permissivePolicy, definerSearchPath, viewRights, serviceRoleClient];
