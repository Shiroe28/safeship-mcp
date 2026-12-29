import { lineAt, type Finding, type Rule } from '../types.js';
import { balancedParens, isPython, isTestPath, stripComments } from './util.js';

const corsWildcard: Rule = {
  id: 'fastapi/cors-wildcard-credentials',
  severity: 'high',
  description: 'CORSMiddleware with "*" in allow_origins (or a match-all regex) together with allow_credentials=True.',
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isPython(f.path)) continue;
      const text = stripComments(f.content, 'py');
      for (const m of text.matchAll(/add_middleware\s*\(/g)) {
        const call = balancedParens(text, m.index + m[0].length - 1);
        if (!/\bCORSMiddleware\b/.test(call)) continue;
        const wildcard = /allow_origins\s*=\s*[[(][^\])]*["']\*["']/.test(call) || /allow_origin_regex\s*=\s*r?["']\.\*["']/.test(call);
        const creds = /allow_credentials\s*=\s*True\b/.test(call);
        if (wildcard && creds) {
          out.push({
            ruleId: 'fastapi/cors-wildcard-credentials', severity: 'high', file: f.path, line: lineAt(text, m.index),
            message: 'Any origin may send credentialed requests (cookies/auth headers) to this API.',
            fix: 'List explicit origins, e.g. allow_origins=["https://app.example.com"], or set allow_credentials=False.',
          });
        }
      }
    }
    return out;
  },
};

const SUBPROCESS = 'run|call|check_call|check_output|Popen';

/** Matches calls to these functions of a module, also under the names a file imports them by. */
function callsTo(module: string, functions: string, text: string): RegExp {
  const modules = [module, ...[...text.matchAll(new RegExp(`\\bimport\\s+${module}\\s+as\\s+(\\w+)`, 'g'))].map(m => m[1]!)];
  const names: string[] = [];
  for (const m of text.matchAll(new RegExp(`\\bfrom\\s+${module}\\s+import\\s+(?:\\(([^)]*)\\)|([^\\n;]+))`, 'g'))) {
    for (const part of (m[1] ?? m[2]!).split(',')) {
      const [, name, alias] = /^\s*(\w+)(?:\s+as\s+(\w+))?\s*$/.exec(part) ?? [];
      if (name && new RegExp(`^(?:${functions})$`).test(name)) names.push(alias ?? name);
    }
  }
  const direct = names.length ? `|(?<![\\w.])(?<!\\bdef\\s+)(?:${names.join('|')})` : '';
  return new RegExp(`(?:\\b(?:${modules.join('|')})\\.(?:${functions})${direct})\\s*\\(`, 'g');
}

const shellTrue: Rule = {
  id: 'python/shell-injection',
  severity: 'high',
  description: 'subprocess / os.system calls with shell=True or string commands.',
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isPython(f.path)) continue;
      const text = stripComments(f.content, 'py');
      for (const m of text.matchAll(callsTo('subprocess', SUBPROCESS, text))) {
        const call = balancedParens(text, m.index + m[0].length - 1);
        if (/\bshell\s*=\s*True\b/.test(call)) {
          out.push({
            ruleId: 'python/shell-injection', severity: 'high', file: f.path, line: lineAt(text, m.index),
            message: 'shell=True passes the command through /bin/sh; any user input becomes command injection.',
            fix: 'Pass an argument list with shell=False, e.g. subprocess.run(["ls", path], check=True).',
          });
        }
      }
      for (const m of text.matchAll(/(?<!\bdef\s+)\bcreate_subprocess_shell\s*\(/g)) {
        out.push({
          ruleId: 'python/shell-injection', severity: 'high', file: f.path, line: lineAt(text, m.index),
          message: 'create_subprocess_shell runs the command through the shell.',
          fix: 'Use asyncio.create_subprocess_exec(program, *args) with separate arguments.',
        });
      }
      for (const m of text.matchAll(callsTo('os', 'system|popen', text))) {
        out.push({
          ruleId: 'python/shell-injection', severity: 'high', file: f.path, line: lineAt(text, m.index),
          message: 'os.system/os.popen runs through the shell.',
          fix: 'Use subprocess.run([...], shell=False) with an argument list.',
        });
      }
    }
    return out;
  },
};

const evalExec: Rule = {
  id: 'python/eval-exec',
  severity: 'high',
  description: 'eval()/exec() calls that can execute attacker-controlled code.',
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isPython(f.path)) continue;
      const text = stripComments(f.content, 'py').replace(/("""|''')[\s\S]*?\1/g, s => s.replace(/[^\n]/g, ' '));
      for (const m of text.matchAll(/(?<![\w.])(eval|exec)\s*\(/g)) {
        if (/^\s*\(\s*["'][^"']*["']\s*\)/.test(text.slice(m.index + m[1]!.length))) continue; // literal-only argument
        out.push({
          ruleId: 'python/eval-exec', severity: 'high', file: f.path, line: lineAt(text, m.index),
          message: `${m[1]}() executes arbitrary Python.`,
          fix: 'Use ast.literal_eval for data, json.loads for JSON, or an explicit dispatch table.',
        });
      }
    }
    return out;
  },
};

const unsafeLoad: Rule = {
  id: 'python/unsafe-deserialization',
  severity: 'high',
  description: 'yaml.load without a safe loader, and pickle, which both can run code from the data.',
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isPython(f.path)) continue;
      const text = stripComments(f.content, 'py');
      const report = (index: number, severity: Finding['severity'], message: string, fix: string) =>
        out.push({ ruleId: 'python/unsafe-deserialization', severity, file: f.path, line: lineAt(text, index), message, fix });
      for (const m of text.matchAll(callsTo('yaml', 'load|load_all|unsafe_load|unsafe_load_all', text))) {
        if (/\b(?:C?SafeLoader|C?BaseLoader|C?FullLoader)\b/.test(balancedParens(text, m.index + m[0].length - 1))) continue;
        report(m.index, 'high', 'yaml.load can create any Python object, so the file can run code.', 'Use yaml.safe_load(...).');
      }
      // Often a file the program wrote itself, so this does not block a deploy.
      for (const m of text.matchAll(callsTo('(?:pickle|cPickle|cloudpickle|dill)', 'loads?', text))) {
        report(m.index, 'medium', 'Loading a pickle runs code from the data.', 'Use json.loads for anything a user can send or change.');
      }
    }
    return out;
  },
};

const SQL_START = /^\s*(?:select|insert|update|delete|replace|with|create|alter|drop|truncate)\b/i;
/** A placeholder list such as `{",".join("?" * n)}` holds no values. */
const PLACEHOLDER_LIST = /\?|%s|placeholders?/i;

/** Whether this call gets SQL with values pasted into the text. */
function pastesIntoSql(call: string): boolean {
  const m = /^\(\s*(?:(?:\w+\.)?text\s*\(\s*)?([a-z]{0,2})("""|\'\'\'|"|')([\s\S]*?)(?<!\\)\2\s*(%(?!=)|\+|\.format\s*\()?/i.exec(call);
  if (!m || !SQL_START.test(m[3]!)) return false;
  if (m[4]) return true;
  if (!/f/i.test(m[1]!)) return false;
  const values = [...m[3]!.replace(/\{\{|\}\}/g, '').matchAll(/\{([^{}]+)\}/g)];
  return values.some(v => !PLACEHOLDER_LIST.test(v[1]!));
}

const sqlInjection: Rule = {
  id: 'python/sql-injection',
  severity: 'high',
  description: 'SQL built with an f-string, %, + or .format() and passed to execute().',
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isPython(f.path) || isTestPath(f.path)) continue;
      const text = stripComments(f.content, 'py');
      for (const m of text.matchAll(/\.(?:execute|executemany|executescript)\s*\(/g)) {
        if (!pastesIntoSql(balancedParens(text, m.index + m[0].length - 1))) continue;
        out.push({
          ruleId: 'python/sql-injection', severity: 'high', file: f.path, line: lineAt(text, m.index),
          message: 'Values are pasted into the SQL text, so input can change the query.',
          fix: 'Pass them as parameters, e.g. cur.execute("select * from users where id = %s", (user_id,)).',
        });
      }
    }
    return out;
  },
};

const HTTP_CALL = /\.(?:get|post|put|patch|delete|head|options|request|stream)\s*\(|\b(?:Async)?Client\s*\(/g;

const tlsOff: Rule = {
  id: 'python/tls-verify-off',
  severity: 'high',
  description: 'HTTPS requests that do not check the certificate (verify=False).',
  run(ctx) {
    const out: Finding[] = [];
    for (const f of ctx.files) {
      if (!isPython(f.path) || isTestPath(f.path)) continue;
      const text = stripComments(f.content, 'py');
      const calls = [...text.matchAll(HTTP_CALL)].filter(m => /[(,]\s*verify\s*=\s*False\b/.test(balancedParens(text, m.index + m[0].length - 1)));
      for (const m of [...calls, ...text.matchAll(/\.verify\s*=\s*False\b|\bssl\._create_unverified_context\b/g)]) {
        out.push({
          ruleId: 'python/tls-verify-off', severity: 'high', file: f.path, line: lineAt(text, m.index),
          message: 'The certificate is not checked, so anyone on the network can read and change this traffic.',
          fix: 'Remove it. For a private certificate, pass its file: verify="/path/to/ca.pem".',
        });
      }
    }
    return out;
  },
};

export const fastapiRules: Rule[] = [corsWildcard, shellTrue, evalExec, unsafeLoad, sqlInjection, tlsOff];
