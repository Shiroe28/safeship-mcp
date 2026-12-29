<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="assets/banner.svg">
    <img src="assets/promo.webp" alt="SafeShip flags missing row-level security in a Supabase migration and passes the audit after the fix." width="100%">
  </picture>
</p>

<p align="center">
  <img alt="Node 20+" src="https://img.shields.io/badge/node-20%2B-339933">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-stdio-6E56CF">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue">
</p>

# safeship-mcp

A local [Model Context Protocol](https://modelcontextprotocol.io) server that audits a codebase for security and configuration issues before deployment. It covers Next.js, Supabase, Python/FastAPI and `.env` hygiene.

- **Local and read-only.** No network access, no telemetry; source code never leaves the machine.
- **No build required.** Regex rules handle SQL, Python and env files; Babel AST rules handle JavaScript and TypeScript.
- **Compact output.** Reports stay under ~800 tokens unless you ask for more with `maxFindings`. They are ordered by severity, and include a fix for every finding.

## Installation

Requires Node.js 20 or later.

```bash
git clone https://github.com/Shiroe28/safeship-mcp.git
cd safeship-mcp
npm install
npm run build
```

## Configuration

**Claude Code**

```bash
claude mcp add safeship -- node /absolute/path/to/safeship-mcp/dist/index.js
```

**Claude Desktop, Cursor, VS Code and other MCP clients**

```json
{
  "mcpServers": {
    "safeship": {
      "command": "node",
      "args": ["/absolute/path/to/safeship-mcp/dist/index.js"]
    }
  }
}
```

On Windows, use forward slashes in the path, for example `C:/Users/you/safeship-mcp/dist/index.js`.

## Usage

Ask your assistant to audit the project, for example *"Audit this project with safeship before I deploy."* In Claude Code you can also run the bundled prompt `/mcp__safeship__pre_deploy_check`, which audits, fixes blocking findings and re-runs until the audit passes.

| Name | Type | Description |
| --- | --- | --- |
| `audit_project` | Tool | Audits a directory and returns a report |
| `list_rules` | Tool | Lists every rule with its severity |
| `pre_deploy_check` | Prompt | Audit, fix blocking findings, re-run |

`audit_project` arguments:

| Argument | Default | Description |
| --- | --- | --- |
| `path` | Server working directory | Absolute path to the project root |
| `minSeverity` | `low` | Lowest severity reported: `critical`, `high`, `medium`, `low` |
| `maxFindings` | Up to `25` that fit in ~800 tokens | Maximum findings listed (1–100). When set, only this number limits the report |

Example report:

```text
safeship audit: BLOCK DEPLOY
10 files, 296ms | critical 5, high 9, medium 0, low 1
- [CRIT] .env secrets/env-tracked: .env is tracked by git. Fix: git rm --cached .env, add it to .gitignore, rotate secrets.
- [CRIT] supabase/migrations/001_init.sql:1 supabase/rls-missing: Table "profiles" has no row level security. Fix: alter table public.profiles enable row level security;
- [HIGH] app/api/posts/route.ts:7 nextjs/unauthenticated-route: POST handler has no auth check. Fix: verify the session before handling the request.
```

The verdict is `BLOCK DEPLOY` when any critical or high finding exists, `REVIEW` when only medium or low findings exist or something could not be checked, and `PASS` otherwise.

## Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `secrets/hardcoded-key` | Critical / High | Provider API keys, private keys, Supabase secret keys and `service_role` JWTs, high-entropy secrets in source |
| `secrets/public-env-secret` | Critical | Secrets exposed via `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_` |
| `secrets/env-tracked` | Critical | `.env` files committed to git |
| `secrets/env-example-drift` | Low / High | Keys missing from `.env.example`; real values inside it |
| `nextjs/client-secret-env` | Critical / Medium | `"use client"` files reading non-public `process.env` variables |
| `nextjs/unauthenticated-route` | High | `route.ts` POST/PUT/PATCH/DELETE handlers, and `pages/api` handlers that write data, without an auth or signature check |
| `nextjs/unauthenticated-server-action` | High / Medium | `"use server"` actions without an auth check |
| `nextjs/dangerous-html` | High | `dangerouslySetInnerHTML` with unsanitized dynamic content |
| `javascript/eval` | High | `eval()` / `new Function()` on text that is not fixed |
| `javascript/shell-injection` | High | `exec()` / `execSync()` with values pasted into the command |
| `javascript/inner-html` | Medium | `innerHTML`, `outerHTML` or `insertAdjacentHTML` with HTML that is not fixed or sanitized |
| `supabase/rls-missing` | Critical | Public tables without row level security, or RLS disabled |
| `supabase/permissive-policy` | High | Write policies using `USING (true)` / `WITH CHECK (true)` |
| `supabase/definer-search-path` | Medium | `SECURITY DEFINER` functions without a fixed `search_path` |
| `supabase/view-bypasses-rls` | Medium | Public views without `security_invoker`, which skip row level security |
| `supabase/service-role-client` | Critical | `service_role` referenced in client-side code |
| `fastapi/cors-wildcard-credentials` | High | `"*"` in `allow_origins` combined with `allow_credentials=True` |
| `python/shell-injection` | High | `shell=True`, `os.system`, `os.popen`, `create_subprocess_shell` |
| `python/eval-exec` | High | `eval()` / `exec()` on non-literal input |
| `python/unsafe-deserialization` | High / Medium | `yaml.load` without a safe loader, `pickle.load` |
| `python/sql-injection` | High | SQL built with an f-string, `%`, `+` or `.format()` inside `execute()` |
| `python/tls-verify-off` | High | `verify=False` and unverified SSL contexts |

Scanned: `.ts .tsx .mts .cts .js .jsx .mjs .cjs .py .sql` and `.env*` files. `.json .yml .yaml` files are only searched for provider keys, without lock files, and `.vue .svelte .astro` files only for secrets. Skipped: `node_modules`, `.next`, `.git`, `dist`, `build`, `.venv`, `venv`, `__pycache__`, `.turbo`, `coverage`, `out`, `.cache`. Files over 1 MB are not scanned either, and the report names them.

## Suppressing findings

Add `safeship-ignore` on the flagged line or the line above, optionally followed by rule ids:

```ts
// safeship-ignore nextjs/dangerous-html -- sanitized at build time
<div dangerouslySetInnerHTML={{ __html: trusted }} />
```

Use `#` in Python, `--` in SQL and `{/* */}` in JSX. Put `safeship-ignore-file` in the first five lines of a file to skip the whole file.

To exclude paths or disable rules project-wide, add a `.safeshipignore` file at the project root:

```text
legacy/
scripts/*.gen.ts
rule:secrets/env-example-drift
```

Suppressed findings are still counted in the report header.

## Development

```bash
npm run build       # compile to dist/
npm test            # build and run fixture tests (Node 22.18+)
npm run qa          # stdio integrity, build, MCP smoke test, tests
npm run git-check   # branch, remote and commit trailer checks
```

Diagnostics are written to stderr; stdout is reserved for JSON-RPC.

Work is done on `feat/*` branches and merged by pull request into `dev`, then released to `main` by pull request.

## Limitations

safeship uses static heuristics and does not replace a security review. Auth detection recognizes common calls such as `auth()`, `getUser()` and `verify*()`. A route protected only by a custom helper or by `middleware.ts` (`proxy.ts` since Next.js 16) may need an inline suppression.

## License

[MIT](LICENSE)
