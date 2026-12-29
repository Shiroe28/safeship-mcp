import { parse } from '@babel/parser';
import traverse, { type NodePath } from '@babel/traverse';
import type * as t from '@babel/types';
import type { Finding, Rule, ScanContext, SourceFile } from '../types.js';
import { isCode, isTestPath } from './util.js';

const SENSITIVE = /SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|PASSWORD|PASSWD|DATABASE_URL|DB_URL|ADMIN|TOKEN|API_KEY/;
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const ROUTE_FILE = /(^|\/)app\/(.*\/)?route\.(ts|tsx|js|jsx|mjs)$/;
const API_FILE = /(^|\/)pages\/api\/.*\.(ts|tsx|js|jsx|mjs)$/;
/** Call names that count as an authentication / authorization / signature check. */
const AUTH_CALL = /^(auth|getServerSession|getSession|getUser|getCurrentUser|currentUser|getAuth|getToken|getClaims|requireAuth\w*|requireUser|requireSession|requireAdmin|withAuth\w*|checkAuth\w*|isAuthenticated|isAuthorized|authenticate\w*|authorize\w*|assertAuth\w*|ensureAuth\w*|verify\w*|validate\w*(Token|Session|Signature|Request|Key)|constructEvent\w*|validateRequest|protect)$/i;
const AUTH_STRING = /^(authorization|x-api-key|stripe-signature|x-hub-signature(-256)?|svix-signature|x-signature|x-webhook-secret|cron_secret)$/i;
const DB_WRITE = /^(insert|update|upsert|delete|destroy|remove|create\w*|save|deleteMany|updateMany|createMany|execute|exec|query|rpc)$/;
const SANITIZER = /sanitize|purify|escape|xss/i;

type AstCache = Map<string, t.File | null>;

function parseFile(file: SourceFile, cache: AstCache): t.File | null {
  if (cache.has(file.path)) return cache.get(file.path)!;
  let ast: t.File | null = null;
  try {
    ast = parse(file.content, {
      sourceType: 'module',
      errorRecovery: true,
      plugins: /\.[cm]?ts$/.test(file.path) ? ['typescript'] : ['typescript', 'jsx'],
    }) as unknown as t.File;
  } catch {
    try {
      ast = parse(file.content, { sourceType: 'module', errorRecovery: true, plugins: ['jsx', 'flow'] }) as unknown as t.File;
    } catch (err) {
      console.error(`[safeship] could not parse ${file.path}: ${err instanceof Error ? err.message : err}`);
    }
  }
  cache.set(file.path, ast);
  return ast;
}

const directives = (body: { directives?: t.Directive[] }) => (body.directives ?? []).map(d => d.value.value);

export function calleeName(callee: t.Node): string | null {
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
    const p = callee.property;
    return p.type === 'Identifier' ? p.name : p.type === 'StringLiteral' ? p.value : null;
  }
  return null;
}

interface Signals { auth: boolean; dbWrite: boolean }

/** Scans a function (and functions it defines inline) for auth checks and DB writes. */
function signals(path: NodePath): Signals {
  const s: Signals = { auth: false, dbWrite: false };
  path.traverse({
    CallExpression(p) {
      const name = calleeName(p.node.callee);
      if (name && AUTH_CALL.test(name)) s.auth = true;
      if (name && DB_WRITE.test(name)) s.dbWrite = true;
    },
    StringLiteral(p) { if (AUTH_STRING.test(p.node.value)) s.auth = true; },
    MemberExpression(p) {
      const prop = p.node.property;
      if (prop.type === 'Identifier' && /^(CRON_SECRET|API_SECRET|WEBHOOK_SECRET)$/.test(prop.name)) s.auth = true;
    },
  });
  return s;
}

const WRITE = /^(insert|update|upsert|delete|create|deleteMany|updateMany|createMany)$/;
const DATABASE = /^(db|prisma|supabase\w*|knex|tx|trx)$/i;

/** `db.user.delete(...)` or `supabase.from("x").insert(...)`: a write that starts at a database. */
function writesToDatabase(path: NodePath): boolean {
  let found = false;
  path.traverse({
    CallExpression(p) {
      if (p.node.callee.type !== 'MemberExpression' || !WRITE.test(calleeName(p.node.callee) ?? '')) return;
      let at: t.Node = p.node.callee;
      while (at.type === 'MemberExpression' || at.type === 'CallExpression') at = at.type === 'CallExpression' ? at.callee : at.object;
      if (at.type === 'Identifier' && DATABASE.test(at.name)) found = true;
    },
  });
  return found;
}

/** Auth helpers wrapping a handler: `export const POST = withAuth(async () => ...)`. */
function wrappedByAuth(init: t.Node | null | undefined): boolean {
  return !!init && init.type === 'CallExpression' && AUTH_CALL.test(calleeName(init.callee) ?? '');
}

export function forEachFile(ctx: ScanContext, cb: (file: SourceFile, ast: t.File) => void): void {
  const cache: AstCache = (ctx as ScanContext & { __ast?: AstCache }).__ast ??= new Map();
  for (const file of ctx.files) {
    if (!isCode(file.path) || isTestPath(file.path)) continue;
    const ast = parseFile(file, cache);
    if (ast) cb(file, ast);
    else if (!ctx.unread.includes(file.path)) ctx.unread.push(file.path);
  }
}

export const lineOf = (n: t.Node) => n.loc?.start.line ?? 0;

const isProcessEnv = (n: t.Node | null | undefined) =>
  n?.type === 'MemberExpression' && n.object.type === 'Identifier' && n.object.name === 'process' && n.property.type === 'Identifier' && n.property.name === 'env';

const clientSecretEnv: Rule = {
  id: 'nextjs/client-secret-env',
  severity: 'critical',
  description: '"use client" components reading non-public process.env variables (server secrets in the browser bundle).',
  run(ctx) {
    const out: Finding[] = [];
    forEachFile(ctx, (file, ast) => {
      if (!directives(ast.program).includes('use client')) return;
      const report = (key: t.Node, node: t.Node) => {
        const name = key.type === 'Identifier' ? key.name : key.type === 'StringLiteral' ? key.value : null;
        if (!name || name.startsWith('NEXT_PUBLIC_') || name === 'NODE_ENV') return;
        const secret = SENSITIVE.test(name);
        out.push({
          ruleId: 'nextjs/client-secret-env', severity: secret ? 'critical' : 'medium', file: file.path, line: lineOf(node),
          message: secret
            ? `Client component reads server secret ${name}; if it is ever inlined or proxied it leaks to every visitor.`
            : `Client component reads ${name}, which is undefined in the browser (only NEXT_PUBLIC_ vars are inlined).`,
          fix: secret
            ? 'Move this logic into a Server Component, route handler or server action and pass only the result to the client.'
            : 'Read it on the server, or rename to NEXT_PUBLIC_ only if the value is safe to publish.',
        });
      };
      traverse(ast, {
        MemberExpression(p) {
          if (isProcessEnv(p.node.object)) report(p.node.property, p.node);
        },
        // const { STRIPE_SECRET } = process.env
        VariableDeclarator(p) {
          if (p.node.id.type !== 'ObjectPattern' || !isProcessEnv(p.node.init)) return;
          for (const prop of p.node.id.properties) if (prop.type === 'ObjectProperty' && !prop.computed) report(prop.key, prop);
        },
      });
    });
    return out;
  },
};

/** Next.js 16 calls middleware `proxy`. Any file can have that name, so it must be next to the app or pages folder. */
function isMiddleware(ctx: ScanContext, path: string): boolean {
  if (/(^|\/)middleware\.[jt]s$/.test(path)) return true;
  const dir = /^(.*\/)?proxy\.[jt]s$/.exec(path);
  if (!dir) return false;
  const at = dir[1] ?? '';
  return ctx.files.some(f => f.path.startsWith(`${at}app/`) || f.path.startsWith(`${at}pages/`));
}

const unauthenticatedRoute: Rule = {
  id: 'nextjs/unauthenticated-route',
  severity: 'high',
  description: 'Route handlers for POST/PUT/PATCH/DELETE, and pages/api handlers that write data, with no visible auth or signature check.',
  run(ctx) {
    const out: Finding[] = [];
    const middlewareAuth = ctx.files.find(f => isMiddleware(ctx, f.path) && /\b(auth|getToken|getSession|clerkMiddleware|withAuth|updateSession|getUser)\b/.test(f.content))?.path;
    forEachFile(ctx, (file, ast) => {
      if (!ROUTE_FILE.test(file.path) && !API_FILE.test(file.path)) return;
      const report = (method: string, node: t.Node) => out.push({
        ruleId: 'nextjs/unauthenticated-route', severity: middlewareAuth ? 'medium' : 'high', file: file.path, line: lineOf(node),
        message: `${method} handler performs no auth, session or signature check${middlewareAuth ? ` (${middlewareAuth} may cover it; verify the matcher)` : ''}; anyone can call it.`,
        fix: 'Check the session first (e.g. const user = await auth(); if (!user) return new Response(null, { status: 401 })), or verify the webhook signature.',
      });
      if (API_FILE.test(file.path)) {
        // One function answers every method here, so only a write shows that it changes something.
        traverse(ast, {
          ExportDefaultDeclaration(p) {
            const wrapped = p.node.declaration.type === 'CallExpression' && wrappedByAuth(p.node.declaration);
            if (!wrapped && writesToDatabase(p.parentPath) && !signals(p.parentPath).auth) report('API', p.node);
          },
        });
        return;
      }
      traverse(ast, {
        ExportNamedDeclaration(p) {
          const decl = p.get('declaration');
          if (decl.isFunctionDeclaration() && decl.node.id && MUTATING_METHODS.has(decl.node.id.name)) {
            if (!signals(decl).auth) report(decl.node.id.name, decl.node);
          } else if (decl.isVariableDeclaration()) {
            for (const d of decl.get('declarations')) {
              const id = d.node.id;
              if (id.type !== 'Identifier' || !MUTATING_METHODS.has(id.name)) continue;
              if (wrappedByAuth(d.node.init) || signals(d).auth) continue;
              report(id.name, d.node);
            }
          }
          for (const spec of p.node.specifiers) {
            if (spec.type !== 'ExportSpecifier' || spec.exported.type !== 'Identifier' || !MUTATING_METHODS.has(spec.exported.name)) continue;
            const local = spec.local.type === 'Identifier' ? p.scope.getBinding(spec.local.name) : undefined;
            if (local && !signals(local.path).auth && !(local.path.isVariableDeclarator() && wrappedByAuth(local.path.node.init))) report(spec.exported.name, spec);
          }
        },
      });
    });
    return out;
  },
};

/** Names that a file exports apart from where they are made: `export { save }` or `export default save`. */
function exportedLater(ast: t.File): Set<string> {
  const names = new Set<string>();
  for (const node of ast.program.body) {
    if (node.type === 'ExportDefaultDeclaration' && node.declaration.type === 'Identifier') names.add(node.declaration.name);
    if (node.type !== 'ExportNamedDeclaration' || node.source) continue;
    for (const spec of node.specifiers) if (spec.type === 'ExportSpecifier' && spec.local.type === 'Identifier') names.add(spec.local.name);
  }
  return names;
}

const unauthenticatedAction: Rule = {
  id: 'nextjs/unauthenticated-server-action',
  severity: 'high',
  description: 'Server Actions ("use server") that write data without checking the caller.',
  run(ctx) {
    const out: Finding[] = [];
    forEachFile(ctx, (file, ast) => {
      const fileLevel = directives(ast.program).includes('use server');
      const listed = exportedLater(ast);
      const check = (name: string, fn: NodePath<t.Function>, node: t.Node) => {
        if (!fn.node.async) return;
        const s = signals(fn);
        if (s.auth) return;
        out.push({
          ruleId: 'nextjs/unauthenticated-server-action', severity: s.dbWrite ? 'high' : 'medium', file: file.path, line: lineOf(node),
          message: `Server action ${name} is a public POST endpoint with no auth check${s.dbWrite ? ' and it writes data' : ''}.`,
          fix: 'Verify the user at the top of the action (const user = await getUser(); if (!user) throw new Error("Unauthorized")) and check ownership.',
        });
      };
      traverse(ast, {
        Function(p) {
          const inline = p.node.body.type === 'BlockStatement' && directives(p.node.body).includes('use server');
          let exported = false;
          let name = 'anonymous';
          if (p.isFunctionDeclaration() && p.node.id) {
            name = p.node.id.name;
            exported = p.parentPath.isExportNamedDeclaration() || p.parentPath.isExportDefaultDeclaration() || (p.parentPath.isProgram() && listed.has(name));
          } else if (p.parentPath.isVariableDeclarator() && p.parentPath.node.id.type === 'Identifier') {
            name = p.parentPath.node.id.name;
            const around = p.parentPath.parentPath?.parentPath;
            exported = !!around?.isExportNamedDeclaration() || (!!around?.isProgram() && listed.has(name));
          } else if (p.parentPath.isExportDefaultDeclaration()) {
            exported = true;
          }
          if (inline || (fileLevel && exported)) check(name, p, p.node);
        },
      });
    });
    return out;
  },
};

/** HTML that is written out in the code, or cleaned by a sanitizer. */
export function isSafeHtml(html: t.Node): boolean {
  if (html.type === 'StringLiteral' || (html.type === 'TemplateLiteral' && html.expressions.length === 0)) return true;
  if (html.type !== 'CallExpression') return false;
  return SANITIZER.test(calleeName(html.callee) ?? '') || (html.callee.type === 'MemberExpression' && html.callee.object.type === 'Identifier' && SANITIZER.test(html.callee.object.name));
}

const dangerousHtml: Rule = {
  id: 'nextjs/dangerous-html',
  severity: 'high',
  description: 'dangerouslySetInnerHTML with dynamic, unsanitized content (XSS).',
  run(ctx) {
    const out: Finding[] = [];
    forEachFile(ctx, (file, ast) => {
      traverse(ast, {
        JSXAttribute(p) {
          if (p.node.name.type !== 'JSXIdentifier' || p.node.name.name !== 'dangerouslySetInnerHTML') return;
          const v = p.node.value;
          const expr = v?.type === 'JSXExpressionContainer' ? v.expression : null;
          let html: t.Node | null = null;
          if (expr?.type === 'ObjectExpression') {
            const prop = expr.properties.find((q): q is t.ObjectProperty => q.type === 'ObjectProperty' && ((q.key.type === 'Identifier' && q.key.name === '__html') || (q.key.type === 'StringLiteral' && q.key.value === '__html')));
            html = prop?.value ?? null;
          }
          if (html && isSafeHtml(html)) return;
          out.push({
            ruleId: 'nextjs/dangerous-html', severity: 'high', file: file.path, line: lineOf(p.node),
            message: 'dangerouslySetInnerHTML renders dynamic HTML without sanitization (XSS).',
            fix: 'Render as text, or wrap the value with DOMPurify.sanitize(...) before passing it to __html.',
          });
        },
      });
    });
    return out;
  },
};

export const nextjsRules: Rule[] = [clientSecretEnv, unauthenticatedRoute, unauthenticatedAction, dangerousHtml];
